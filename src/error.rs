use std::fmt;

#[derive(Debug)]
pub enum Error {
    Invalid(String),
    Constraint(String),
    NotFound(String),
    Io(String),
    Db(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Invalid(_) | Error::Constraint(_) | Error::NotFound(_) => 2,
            Error::Io(_) | Error::Db(_) => 1,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Error::Invalid(_) => "INVALID_INPUT",
            Error::Constraint(_) => "CONSTRAINT_VIOLATION",
            Error::NotFound(_) => "NOT_FOUND",
            Error::Io(_) => "IO_ERROR",
            Error::Db(_) => "DB_ERROR",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(s)
            | Error::Constraint(s)
            | Error::NotFound(s)
            | Error::Io(s)
            | Error::Db(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Invalid(format!("invalid JSON: {e}"))
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        match &e {
            rusqlite::Error::SqliteFailure(f, Some(msg))
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::Constraint(msg.clone())
            }
            rusqlite::Error::SqliteFailure(f, None)
                if f.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::Constraint(e.to_string())
            }
            _ => Error::Db(e.to_string()),
        }
    }
}
