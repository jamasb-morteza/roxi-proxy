use serde::Serialize;

#[derive(Serialize)]
pub struct Response<T: Serialize> {
    pub schema_version: u32,
    pub ok: bool,
    pub data: Option<T>,
    pub error: Option<super::ErrorResponse>,
}

impl<T: Serialize> Response<T> {
    pub fn success(data: T) -> Self {
        Self {
            schema_version: 1,
            ok: true,
            data: Some(data),
            error: None,
        }
    }
}

impl Response<()> {
    pub fn failure(error: super::ErrorResponse) -> Self {
        Self {
            schema_version: 1,
            ok: false,
            data: None,
            error: Some(error),
        }
    }
}
