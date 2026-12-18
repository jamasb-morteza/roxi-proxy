use super::{
    ProcessIdentity, launcher_resolution::extract_instance_discriminators, process_start_time,
};
use crate::providers::{
    dto::{
        ApplicationInstanceObservationReport, AttributedProcessDto, LauncherResolutionReport,
        ObservedInstanceClassification, ObservedProcessInstanceDto, OwnedScopeAttributionReport,
    },
    errors::ProviderError,
    models::{
        FileIdentityStamp, InstanceDiscriminator, InstanceDiscriminatorKind,
        MAX_PROC_CMDLINE_BYTES, MAX_SCOPE_PROCESSES, OwnedScopeAnchor, ScopeAttributionStrength,
        compute_instance_fingerprint, is_ambient_shared_cgroup,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Clone, PartialEq, Eq)]
struct ObservedProc {
    pid: u32,
    parent_pid: u32,
    start_ticks: u64,
    exe_path: String,
    exe_basename: String,
    exe_device: u64,
    exe_inode: u64,
    cgroup_path: Option<String>,
    cgroup_device: Option<u64>,
    cgroup_inode: Option<u64>,
    network_namespace_inode: u64,
}

fn read_proc_once(pid: u32) -> Option<ObservedProc> {
    if pid == 0 {
        return None;
    }
    let dir = Path::new("/proc").join(pid.to_string());
    if fs::metadata(&dir).ok()?.uid() != rustix::process::geteuid().as_raw() {
        return None;
    }
    let stat_raw = fs::read_to_string(dir.join("stat")).ok()?;
    let close = stat_raw.rfind(')')?;
    let fields: Vec<&str> = stat_raw.get(close + 1..)?.split_whitespace().collect();
    if fields.len() < 20 {
        return None;
    }
    let parent_pid = fields[1].parse::<u32>().ok()?;
    let start_ticks = fields[19].parse::<u64>().ok()?;
    let exe_meta = fs::metadata(dir.join("exe")).ok()?;
    let exe_link = fs::read_link(dir.join("exe")).ok()?;
    let exe_path = exe_link
        .to_string_lossy()
        .trim_end_matches(" (deleted)")
        .to_owned();
    let exe_basename = Path::new(&exe_path)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let net_meta = fs::metadata(dir.join("ns/net")).ok()?;
    let cgroup_identity = ProcessIdentity::observe(pid);
    if process_start_time(pid)? != start_ticks {
        return None;
    }
    Some(ObservedProc {
        pid,
        parent_pid,
        start_ticks,
        exe_path,
        exe_basename,
        exe_device: exe_meta.dev(),
        exe_inode: exe_meta.ino(),
        cgroup_path: cgroup_identity.as_ref().map(|c| c.cgroup().to_owned()),
        cgroup_device: cgroup_identity.as_ref().map(ProcessIdentity::cgroup_device),
        cgroup_inode: cgroup_identity.as_ref().map(ProcessIdentity::cgroup_inode),
        network_namespace_inode: net_meta.ino(),
    })
}

fn observe_proc_fenced(pid: u32) -> Option<ObservedProc> {
    let first = read_proc_once(pid)?;
    let second = read_proc_once(pid)?;
    (first == second).then_some(first)
}

fn scan_same_uid_procs() -> Result<BTreeMap<u32, ObservedProc>, ProviderError> {
    let mut map = BTreeMap::new();
    let entries = fs::read_dir("/proc").map_err(|_| ProviderError::Storage)?;
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(proc_info) = observe_proc_fenced(pid) {
            map.insert(pid, proc_info);
        }
    }
    Ok(map)
}

fn read_proc_cmdline(pid: u32) -> Option<Vec<String>> {
    let path = PathBuf::from(format!("/proc/{pid}/cmdline"));
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_PROC_CMDLINE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.is_empty() || buf.len() > MAX_PROC_CMDLINE_BYTES {
        return None;
    }
    let mut args = Vec::new();
    for slice in buf.split(|b| *b == 0) {
        if slice.is_empty() && args.is_empty() {
            continue;
        }
        if slice.is_empty() {
            continue;
        }
        args.push(String::from_utf8_lossy(slice).into_owned());
    }
    (!args.is_empty()).then_some(args)
}

fn validate_cgroup_anchor(
    cgroup_path: &str,
    expected_device: u64,
    expected_inode: u64,
) -> Result<PathBuf, ProviderError> {
    if is_ambient_shared_cgroup(cgroup_path) {
        return Err(ProviderError::InvalidField("owned_cgroup_scope"));
    }
    let rel = cgroup_path
        .strip_prefix('/')
        .ok_or(ProviderError::InvalidField("owned_cgroup_scope"))?;
    let cgroup_dir = Path::new("/sys/fs/cgroup").join(rel);
    let meta = fs::symlink_metadata(&cgroup_dir).map_err(|_| ProviderError::Conflict)?;
    if !meta.is_dir() || meta.dev() != expected_device || meta.ino() != expected_inode {
        return Err(ProviderError::Conflict);
    }
    Ok(cgroup_dir)
}

pub fn attribute_owned_scope(
    anchor: &OwnedScopeAnchor,
) -> Result<OwnedScopeAttributionReport, ProviderError> {
    match anchor {
        OwnedScopeAnchor::DedicatedCgroupV2 {
            cgroup_path,
            cgroup_device,
            cgroup_inode,
            expected_root_pid,
        } => {
            let cgroup_dir = validate_cgroup_anchor(cgroup_path, *cgroup_device, *cgroup_inode)?;
            let procs_raw = fs::read_to_string(cgroup_dir.join("cgroup.procs"))
                .map_err(|_| ProviderError::Conflict)?;
            let mut pids = BTreeSet::new();
            for line in procs_raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(pid) = trimmed.parse::<u32>() else {
                    continue;
                };
                pids.insert(pid);
                if pids.len() > MAX_SCOPE_PROCESSES {
                    return Err(ProviderError::Capacity);
                }
            }

            let mut attributed = Vec::new();
            let mut exe_ids = BTreeSet::new();
            let mut verified_root = false;
            for pid in pids {
                let Some(obs) = observe_proc_fenced(pid) else {
                    continue;
                };
                if obs.cgroup_path.as_deref() != Some(cgroup_path.as_str())
                    || obs.cgroup_device != Some(*cgroup_device)
                    || obs.cgroup_inode != Some(*cgroup_inode)
                {
                    continue;
                }
                let is_root = expected_root_pid
                    .is_some_and(|(r_pid, r_start)| r_pid == obs.pid && r_start == obs.start_ticks);
                if is_root {
                    verified_root = true;
                }
                exe_ids.insert((obs.exe_device, obs.exe_inode));
                attributed.push(AttributedProcessDto {
                    pid: obs.pid,
                    parent_pid: obs.parent_pid,
                    start_ticks: obs.start_ticks,
                    executable_basename: obs.exe_basename,
                    executable_device: obs.exe_device,
                    executable_inode: obs.exe_inode,
                    cgroup_path: obs.cgroup_path,
                    cgroup_device: obs.cgroup_device,
                    cgroup_inode: obs.cgroup_inode,
                    network_namespace_inode: obs.network_namespace_inode,
                    is_scope_root: is_root,
                    attributed_by: "owned_cgroup_v2",
                });
            }

            if let Some((root_pid, root_start)) = expected_root_pid {
                if !verified_root {
                    return Err(ProviderError::Conflict);
                }
                if let Some(root_proc) = observe_proc_fenced(*root_pid)
                    && root_proc.start_ticks != *root_start
                {
                    return Err(ProviderError::Conflict);
                }
            }
            let _ = validate_cgroup_anchor(cgroup_path, *cgroup_device, *cgroup_inode)?;

            let attributed_pids: BTreeSet<u32> = attributed.iter().map(|p| p.pid).collect();
            let all_procs = scan_same_uid_procs()?;
            let excluded_same_executable_outside_scope = all_procs
                .values()
                .filter(|p| {
                    !attributed_pids.contains(&p.pid)
                        && exe_ids.contains(&(p.exe_device, p.exe_inode))
                })
                .count();

            Ok(OwnedScopeAttributionReport {
                schema_version: 1,
                attribution_strength: ScopeAttributionStrength::OwnedCgroupV2,
                cgroup_path: Some(cgroup_path.clone()),
                cgroup_device: Some(*cgroup_device),
                cgroup_inode: Some(*cgroup_inode),
                root_pid: expected_root_pid.map(|(p, _)| p),
                root_start_ticks: expected_root_pid.map(|(_, s)| s),
                processes: attributed,
                excluded_same_executable_outside_scope,
                warnings: Vec::new(),
            })
        }
        OwnedScopeAnchor::ProcessTreeRoot {
            root_pid,
            root_start_ticks,
            expected_executable,
        } => {
            if *root_pid == 0 || *root_start_ticks == 0 {
                return Err(ProviderError::InvalidField("process_scope_root"));
            }
            let candidates = scan_same_uid_procs()?;
            let root = candidates
                .get(root_pid)
                .filter(|p| p.start_ticks == *root_start_ticks)
                .cloned()
                .ok_or(ProviderError::Conflict)?;
            if let Some(FileIdentityStamp { device, inode, .. }) = expected_executable
                && (root.exe_device != *device || root.exe_inode != *inode)
            {
                return Err(ProviderError::Conflict);
            }

            let mut selected = BTreeSet::from([*root_pid]);
            loop {
                let added: Vec<u32> = candidates
                    .values()
                    .filter(|item| {
                        !selected.contains(&item.pid)
                            && selected.contains(&item.parent_pid)
                            && candidates
                                .get(&item.parent_pid)
                                .is_some_and(|parent| parent.start_ticks <= item.start_ticks)
                    })
                    .map(|item| item.pid)
                    .collect();
                if added.is_empty() {
                    break;
                }
                selected.extend(added);
                if selected.len() > MAX_SCOPE_PROCESSES {
                    return Err(ProviderError::Capacity);
                }
            }

            let mut processes = Vec::with_capacity(selected.len());
            for pid in &selected {
                let snapshot_proc = &candidates[pid];
                let current = observe_proc_fenced(*pid).ok_or(ProviderError::Conflict)?;
                if current.start_ticks != snapshot_proc.start_ticks
                    || current.parent_pid != snapshot_proc.parent_pid
                {
                    return Err(ProviderError::Conflict);
                }
                processes.push(AttributedProcessDto {
                    pid: current.pid,
                    parent_pid: current.parent_pid,
                    start_ticks: current.start_ticks,
                    executable_basename: current.exe_basename,
                    executable_device: current.exe_device,
                    executable_inode: current.exe_inode,
                    cgroup_path: current.cgroup_path,
                    cgroup_device: current.cgroup_device,
                    cgroup_inode: current.cgroup_inode,
                    network_namespace_inode: current.network_namespace_inode,
                    is_scope_root: current.pid == *root_pid,
                    attributed_by: "owned_process_tree",
                });
            }

            let root_exe = (root.exe_device, root.exe_inode);
            let excluded_same_executable_outside_scope = candidates
                .values()
                .filter(|p| !selected.contains(&p.pid) && (p.exe_device, p.exe_inode) == root_exe)
                .count();

            Ok(OwnedScopeAttributionReport {
                schema_version: 1,
                attribution_strength: ScopeAttributionStrength::ProcessTreeOnly,
                cgroup_path: None,
                cgroup_device: None,
                cgroup_inode: None,
                root_pid: Some(*root_pid),
                root_start_ticks: Some(*root_start_ticks),
                processes,
                excluded_same_executable_outside_scope,
                warnings: vec![
                    "ProcessTreeOnly attribution does not track reparented setsid/double-fork orphans; use OwnedCgroupV2 for authoritative scope containment."
                        .to_owned(),
                ],
            })
        }
    }
}

fn runtime_discriminators(items: &[InstanceDiscriminator]) -> Vec<&InstanceDiscriminator> {
    items
        .iter()
        .filter(|d| d.kind != InstanceDiscriminatorKind::StartupWmClass)
        .collect()
}

pub fn observe_application_instances_for_report(
    report: &LauncherResolutionReport,
) -> Result<ApplicationInstanceObservationReport, ProviderError> {
    let shared_executable = report.instance_separation.shared_executable;
    let target_fingerprint = report.instance_separation.instance_fingerprint.clone();
    let Some(ref target_stamp) = report.real_executable_stamp else {
        return Ok(ApplicationInstanceObservationReport {
            schema_version: 1,
            application_id: report.application_id.clone(),
            target_executable: report.real_executable.clone(),
            target_fingerprint,
            shared_executable,
            matched_instances: Vec::new(),
            distinct_same_executable_instances: Vec::new(),
            ambiguous_same_executable_instances: Vec::new(),
            warnings: vec!["Application real executable is unresolved.".to_owned()],
        });
    };

    let target_rt = runtime_discriminators(&report.instance_separation.discriminators);
    let exe_key = format!("{}:{}", target_stamp.device, target_stamp.inode);
    let procs = scan_same_uid_procs()?;

    let mut matched = Vec::new();
    let mut distinct = Vec::new();
    let mut ambiguous = Vec::new();
    let mut warnings = Vec::new();

    for obs in procs.into_values() {
        if obs.exe_device != target_stamp.device || obs.exe_inode != target_stamp.inode {
            continue;
        }
        let argv = match read_proc_cmdline(obs.pid) {
            Some(args) => args,
            None => {
                if observe_proc_fenced(obs.pid).as_ref() != Some(&obs) {
                    continue;
                }
                Vec::new()
            }
        };
        let proc_discriminators =
            extract_instance_discriminators(&argv, &obs.exe_basename, &[], None);
        let proc_fingerprint = compute_instance_fingerprint(&exe_key, &proc_discriminators);
        let proc_rt = runtime_discriminators(&proc_discriminators);

        let classification = if !shared_executable {
            if !proc_rt.is_empty() && !target_rt.is_empty() && proc_rt != target_rt {
                ObservedInstanceClassification::DistinctInstanceSameExecutable
            } else {
                ObservedInstanceClassification::MatchedInstance
            }
        } else if proc_rt.is_empty() {
            ObservedInstanceClassification::AmbiguousSharedExecutable
        } else if !target_rt.is_empty() && proc_rt == target_rt {
            ObservedInstanceClassification::MatchedInstance
        } else {
            ObservedInstanceClassification::DistinctInstanceSameExecutable
        };

        let dto = ObservedProcessInstanceDto {
            pid: obs.pid,
            parent_pid: obs.parent_pid,
            start_ticks: obs.start_ticks,
            executable_path: obs.exe_path,
            executable_device: obs.exe_device,
            executable_inode: obs.exe_inode,
            cgroup_path: obs.cgroup_path,
            classification,
            instance_fingerprint: proc_fingerprint,
            discriminators: proc_discriminators,
        };
        match classification {
            ObservedInstanceClassification::MatchedInstance => matched.push(dto),
            ObservedInstanceClassification::DistinctInstanceSameExecutable => distinct.push(dto),
            ObservedInstanceClassification::AmbiguousSharedExecutable => ambiguous.push(dto),
        }
    }

    if !ambiguous.is_empty() {
        warnings.push(
            "One or more running processes share the target executable without distinguishing instance arguments."
                .to_owned(),
        );
    }

    Ok(ApplicationInstanceObservationReport {
        schema_version: 1,
        application_id: report.application_id.clone(),
        target_executable: report.real_executable.clone(),
        target_fingerprint,
        shared_executable,
        matched_instances: matched,
        distinct_same_executable_instances: distinct,
        ambiguous_same_executable_instances: ambiguous,
        warnings,
    })
}
