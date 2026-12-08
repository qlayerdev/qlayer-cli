//! Raw declarations for `native/cellframe-shim/qcf_shim.h` (ABI version 3).
//! Hand-written and reviewed; no bindgen, no direct DAP symbols. Only the
//! `cellframe-adapter` crate may call these.
#![no_std]
use core::ffi::c_int;

pub const QCF_ABI_VERSION: u32 = 3;

pub const QCF_OK: c_int = 0;
pub const QCF_VALID: c_int = 0;
pub const QCF_INVALID: c_int = 1;
pub const QCF_ERR_ARG: c_int = -1;
pub const QCF_ERR_UNSUPPORTED: c_int = -2;
pub const QCF_ERR_INTERNAL: c_int = -3;
pub const QCF_ERR_CAPACITY: c_int = -4;
pub const QCF_ERR_MALFORMED: c_int = -5;
pub const QCF_ERR_KEY_MISMATCH: c_int = -6;

pub const QCF_ALG_DILITHIUM: c_int = 1;
pub const QCF_ALG_FALCON: c_int = 2;

/// Opaque key owned by C. Free only with [`qcf_key_free`].
#[repr(C)]
pub struct qcf_key {
    _private: [u8; 0],
    _pin: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

unsafe extern "C" {
    pub fn qcf_abi_version() -> u32;
    pub fn qcf_init() -> c_int;
    pub fn qcf_keygen(alg: c_int, out_key: *mut *mut qcf_key) -> c_int;
    pub fn qcf_key_free(key: *mut qcf_key);
    pub fn qcf_public_key(
        key: *const qcf_key,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    pub fn qcf_sign(
        key: *mut qcf_key,
        msg: *const u8,
        msg_len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    pub fn qcf_verify(
        alg: c_int,
        sig: *const u8,
        sig_len: usize,
        msg: *const u8,
        msg_len: usize,
        expected_pub: *const u8,
        expected_pub_len: usize,
    ) -> c_int;
    /// ABI 2. Writes the serialized private key into `out`. The caller must keep the
    /// bytes in memory it wipes and encrypt them before they reach a file; they must
    /// never enter an IPC frame or a log.
    pub fn qcf_key_export_private(
        key: *const qcf_key,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    /// ABI 2. Rebuilds a key from the buffers of `qcf_key_export_private` and
    /// `qcf_public_key`; on success `*out_key` is owned by the caller.
    pub fn qcf_key_import(
        alg: c_int,
        private_key: *const u8,
        private_key_len: usize,
        public_key: *const u8,
        public_key_len: usize,
        out_key: *mut *mut qcf_key,
    ) -> c_int;
}
