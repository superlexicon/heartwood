//! Thread-Safe FFI Wrapper over `libmariadb` for Multi-Master 3-Node MariaDB Galera Benchmarking.
#![allow(dead_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong};
use std::ptr;
use std::sync::Once;

use anyhow::{Result, bail};

static INIT_MYSQL_LIB: Once = Once::new();

#[repr(C)]
pub struct Mysql {
    _priv: [u8; 0],
}

#[repr(C)]
pub struct MysqlRes {
    _priv: [u8; 0],
}

unsafe extern "C" {
    fn mysql_server_init(argc: c_int, argv: *mut *mut c_char, groups: *mut *mut c_char) -> c_int;
    fn mysql_init(mysql: *mut Mysql) -> *mut Mysql;
    fn mysql_real_connect(
        mysql: *mut Mysql,
        host: *const c_char,
        user: *const c_char,
        passwd: *const c_char,
        db: *const c_char,
        port: c_uint,
        unix_socket: *const c_char,
        clientflag: c_ulong,
    ) -> *mut Mysql;
    fn mysql_real_query(mysql: *mut Mysql, q: *const c_char, length: c_ulong) -> c_int;
    fn mysql_store_result(mysql: *mut Mysql) -> *mut MysqlRes;
    fn mysql_fetch_row(res: *mut MysqlRes) -> *mut *mut c_char;
    fn mysql_num_fields(res: *mut MysqlRes) -> c_uint;
    fn mysql_free_result(res: *mut MysqlRes);
    fn mysql_errno(mysql: *mut Mysql) -> c_uint;
    fn mysql_error(mysql: *mut Mysql) -> *const c_char;
    fn mysql_close(mysql: *mut Mysql);
}

fn ensure_lib_initialized() {
    INIT_MYSQL_LIB.call_once(|| unsafe {
        let _ = mysql_server_init(0, ptr::null_mut(), ptr::null_mut());
    });
}

pub struct MariaDbConn {
    conn: *mut Mysql,
}

// Each `MariaDbConn` owns an independent `*mut Mysql` connection handle used by one thread at a time.
unsafe impl Send for MariaDbConn {}

impl MariaDbConn {
    pub fn connect_tcp(host: &str, port: u16, user: &str, db: &str) -> Result<Self> {
        Self::connect_unix_or_tcp(host, port, None, user, db)
    }

    pub fn connect_unix_or_tcp(
        host: &str,
        port: u16,
        unix_socket: Option<&str>,
        user: &str,
        db: &str,
    ) -> Result<Self> {
        ensure_lib_initialized();
        let raw = unsafe { mysql_init(ptr::null_mut()) };
        if raw.is_null() {
            bail!("mysql_init returned null");
        }
        let c_host = CString::new(host)?;
        let c_user = CString::new(user)?;
        let c_db = CString::new(db)?;
        let c_sock = unix_socket.map(CString::new).transpose()?;

        let connected = unsafe {
            mysql_real_connect(
                raw,
                if unix_socket.is_some() {
                    c"localhost".as_ptr()
                } else {
                    c_host.as_ptr()
                },
                c_user.as_ptr(),
                ptr::null(),
                c_db.as_ptr(),
                port as c_uint,
                c_sock.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                0,
            )
        };
        if connected.is_null() {
            let err = unsafe { CStr::from_ptr(mysql_error(raw)).to_string_lossy().into_owned() };
            unsafe { mysql_close(raw) };
            bail!("mysql_real_connect({host}:{port}) failed: {err}");
        }
        Ok(Self { conn: raw })
    }

    pub fn exec(&self, sql: &str) -> Result<()> {
        match self.exec_with_errno(sql) {
            Ok(()) => Ok(()),
            Err((errno, msg)) => bail!("MariaDB exec error ({errno}): {msg} [SQL: {sql}]"),
        }
    }

    /// Executes SQL and returns `Err((mysql_errno, error_message))` on failure
    /// (e.g., `1213` for Galera multi-master write-set certification conflict / BF abort).
    pub fn exec_with_errno(&self, sql: &str) -> Result<(), (u32, String)> {
        let rc = unsafe {
            mysql_real_query(
                self.conn,
                sql.as_ptr() as *const c_char,
                sql.len() as c_ulong,
            )
        };
        if rc != 0 {
            let errno = unsafe { mysql_errno(self.conn) } as u32;
            let err = unsafe {
                CStr::from_ptr(mysql_error(self.conn))
                    .to_string_lossy()
                    .into_owned()
            };
            return Err((errno, err));
        }
        let res = unsafe { mysql_store_result(self.conn) };
        if !res.is_null() {
            unsafe { mysql_free_result(res) };
        }
        Ok(())
    }

    /// Executes a `SELECT` query, fetches every returned row & touches columns to ensure full wire materialization,
    /// returning `(row_count, first_col_i64_if_any)`.
    pub fn query_count(&self, sql: &str) -> Result<(usize, i64)> {
        let rc = unsafe {
            mysql_real_query(
                self.conn,
                sql.as_ptr() as *const c_char,
                sql.len() as c_ulong,
            )
        };
        if rc != 0 {
            let errno = unsafe { mysql_errno(self.conn) };
            let err = unsafe { CStr::from_ptr(mysql_error(self.conn)).to_string_lossy() };
            bail!("MariaDB query error ({errno}): {err}");
        }
        let res = unsafe { mysql_store_result(self.conn) };
        if res.is_null() {
            return Ok((0, 0));
        }
        let n_fields = unsafe { mysql_num_fields(res) } as usize;
        let mut rows = 0usize;
        let mut first_i64 = 0i64;
        loop {
            let row = unsafe { mysql_fetch_row(res) };
            if row.is_null() {
                break;
            }
            if rows == 0 && n_fields > 0 {
                let col0 = unsafe { *row };
                if !col0.is_null() {
                    if let Ok(s) = unsafe { CStr::from_ptr(col0).to_str() } {
                        first_i64 = s.parse::<i64>().unwrap_or_else(|_| {
                            s.parse::<f64>().map(|f| f as i64).unwrap_or(0)
                        });
                    }
                }
            }
            rows += 1;
        }
        unsafe { mysql_free_result(res) };
        Ok((rows, first_i64))
    }

    /// Queries a `SHOW STATUS LIKE '<var>'` pair (`(Variable_name, Value)`) and returns `Value`.
    pub fn query_status_value(&self, status_var: &str) -> Result<Option<String>> {
        let sql = format!("SHOW STATUS LIKE '{status_var}'");
        let rc = unsafe {
            mysql_real_query(
                self.conn,
                sql.as_ptr() as *const c_char,
                sql.len() as c_ulong,
            )
        };
        if rc != 0 {
            let err = unsafe { CStr::from_ptr(mysql_error(self.conn)).to_string_lossy() };
            bail!("MariaDB SHOW STATUS error: {err}");
        }
        let res = unsafe { mysql_store_result(self.conn) };
        if res.is_null() {
            return Ok(None);
        }
        let n_fields = unsafe { mysql_num_fields(res) } as usize;
        let row = unsafe { mysql_fetch_row(res) };
        let val_opt = if !row.is_null() && n_fields >= 2 {
            let col1 = unsafe { *row.add(1) };
            if !col1.is_null() {
                Some(unsafe { CStr::from_ptr(col1).to_string_lossy().into_owned() })
            } else {
                None
            }
        } else {
            None
        };
        unsafe { mysql_free_result(res) };
        Ok(val_opt)
    }

    /// Fetches all single-column or multi-column string rows (used for cross-node outbox change polling).
    pub fn query_two_col_rows(&self, sql: &str) -> Result<Vec<(i64, String)>> {
        let rc = unsafe {
            mysql_real_query(
                self.conn,
                sql.as_ptr() as *const c_char,
                sql.len() as c_ulong,
            )
        };
        if rc != 0 {
            let err = unsafe { CStr::from_ptr(mysql_error(self.conn)).to_string_lossy() };
            bail!("MariaDB query_two_col_rows error: {err}");
        }
        let res = unsafe { mysql_store_result(self.conn) };
        if res.is_null() {
            return Ok(Vec::new());
        }
        let n_fields = unsafe { mysql_num_fields(res) } as usize;
        let mut out = Vec::new();
        loop {
            let row = unsafe { mysql_fetch_row(res) };
            if row.is_null() {
                break;
            }
            if n_fields >= 2 {
                let c0 = unsafe { *row };
                let c1 = unsafe { *row.add(1) };
                let id = if !c0.is_null() {
                    unsafe { CStr::from_ptr(c0).to_str().ok().and_then(|s| s.parse().ok()) }
                        .unwrap_or(0)
                } else {
                    0
                };
                let s = if !c1.is_null() {
                    unsafe { CStr::from_ptr(c1).to_string_lossy().into_owned() }
                } else {
                    String::new()
                };
                out.push((id, s));
            }
        }
        unsafe { mysql_free_result(res) };
        Ok(out)
    }
}

impl Drop for MariaDbConn {
    fn drop(&mut self) {
        if !self.conn.is_null() {
            unsafe {
                mysql_close(self.conn);
            }
        }
    }
}
