use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use sha2::{Digest, Sha384};

const CONTEXT: &[u8] = b"Bitcoin-P2MR-MLDSA65";

/// FIPS 204 ML-DSA-65 verification with the P2MR context string. libcrux selects
/// its AVX2, NEON or portable backend at run time; all three give the same result.
fn verify(pk: [u8; 1952], msg: &[u8], sig: [u8; 3309]) -> bool {
    ml_dsa_65::verify(
        &MLDSA65VerificationKey::new(pk),
        msg,
        CONTEXT,
        &MLDSA65Signature::new(sig),
    )
    .is_ok()
}

/// # Safety
/// The caller supplies readable input and writable output buffers for this call.
#[no_mangle]
pub unsafe extern "C" fn p2mr_mldsa65_sha384(
    data: *const u8,
    data_len: usize,
    out: *mut u8,
) -> i32 {
    if data.is_null() || out.is_null() || data_len > 4_000_000 {
        return 0;
    }
    let data = unsafe { std::slice::from_raw_parts(data, data_len) };
    let digest = Sha384::digest(data);
    unsafe { std::ptr::copy_nonoverlapping(digest.as_ptr(), out, digest.len()) };
    1
}

/// # Safety
/// The caller supplies readable buffers of the stated lengths for this call.
#[no_mangle]
pub unsafe extern "C" fn p2mr_mldsa65_verify(
    pk: *const u8,
    pk_len: usize,
    sig: *const u8,
    sig_len: usize,
    msg: *const u8,
    msg_len: usize,
) -> i32 {
    if pk.is_null()
        || sig.is_null()
        || msg.is_null()
        || pk_len != 1952
        || sig_len != 3309
        || msg_len > 512
    {
        return 0;
    }
    let pk: [u8; 1952] = unsafe { std::slice::from_raw_parts(pk, pk_len) }
        .try_into()
        .unwrap();
    let sig: [u8; 3309] = unsafe { std::slice::from_raw_parts(sig, sig_len) }
        .try_into()
        .unwrap();
    let msg = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    i32::from(verify(pk, msg, sig))
}

#[cfg(test)]
mod tests;
