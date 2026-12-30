#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationEntryPaths {
    pub desktop_file: Option<String>,
    pub executable: Option<String>,
}
