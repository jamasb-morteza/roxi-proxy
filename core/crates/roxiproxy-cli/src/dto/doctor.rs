use serde::Serialize;

#[derive(Serialize)]
pub struct DoctorResponse {
    pub configuration: &'static str,
    pub runtime_path: &'static str,
    pub daemon: &'static str,
    pub ready: bool,
    #[cfg(target_os = "linux")]
    pub status: super::StatusResponse,
}
