use anyhow::anyhow;

use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::pss::{Signature, SigningKey, VerifyingKey};
use rsa::rand_core::OsRng;
use rsa::signature::{RandomizedSigner, SignatureEncoding, SignerMut, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::time::Instant;

// 生成RSA密钥对
fn generate_key_pair() -> Result<KeyPair, anyhow::Error> {
    let mut rng = OsRng;
    let private_key =
        RsaPrivateKey::new(&mut rng, 2048).map_err(|e| anyhow!("生成私钥失败: {}", e))?;

    let public_key = private_key.to_public_key();

    let private_key_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| anyhow!("私钥转PEM失败: {}", e))?
        .to_string();

    let public_key_pem = public_key
        .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
        .map_err(|e| anyhow!("公钥转PEM失败: {}", e))?;

    Ok(KeyPair {
        private_key: private_key_pem,
        public_key: public_key_pem,
    })
}

/// 对消息进行签名
fn sign_message_rsa(private_key_pem: String, message: String) -> Result<Vec<u8>, anyhow::Error> {    let mut rng = OsRng;

    // 解析 PEM 格式的私钥
    let private_key = RsaPrivateKey::from_pkcs8_pem(&private_key_pem)
        .map_err(|e| anyhow!("解析私钥失败: {}", e))?;

    // 创建 PSS 签名器
    let signing_key = SigningKey::<Sha256>::new(private_key);

    // 进行 PSS 签名
    let signature = signing_key.sign_with_rng(&mut rng, message.as_bytes());

    Ok(signature.to_vec())
}

/// 验证签名
fn verify_signature_rsa(
    public_key_pem: String,
    message: String,
    signature: Vec<u8>,
) -> Result<bool, anyhow::Error> {
    // 解析 PEM 格式的公钥
    let public_key = RsaPublicKey::from_public_key_pem(&public_key_pem)
        .map_err(|e| anyhow!("解析公钥失败: {}", e))?;

    // 创建验证器
    let verifying_key = VerifyingKey::<Sha256>::new(public_key);

    // 验证 PSS 签名
    match verifying_key.verify(message.as_bytes(), &Signature::from(Signature::try_from(signature.as_slice())?)) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}

pub fn pow(prefix: String, target_zero: String) -> PowResult {
    let start_time = Instant::now(); // 记录开始时间
    let mut nonce: u64 = 0;
    loop {
        let data = format!("{}{}", prefix, nonce.to_string());
        let hash = hex::encode(Sha256::digest(data.as_bytes()));
        if hash.starts_with(&target_zero) {
            println!("Found hash: {}", hash);
            let duration = start_time.elapsed().as_secs(); // 获取耗时（秒）
            return PowResult {
                data,
                hash,
                nonce,
                duration,
            };
        } else {
            nonce += 1;
        }
        if nonce % 1000000 == 0 {
            println!("Nonce: {}", nonce);
        }
    }
}

pub fn target_zero(count: u8) -> String {
    let mut target_zero = String::new();
    for _ in 0..count {
        target_zero += "0";
    }
    target_zero
}

// 构建返回结构体
pub struct PowResult {
    pub data: String,
    pub hash: String,
    pub nonce: u64,
    pub duration: u64,
}

/// 密钥字符串容器
struct KeyPair {
    // 人类可读格式
    private_key: String, // PKCS#8 PEM
    public_key: String,  // SPKI PEM
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pow() {
        let prefix = String::from("yeyiban");
        let target_zero = target_zero(8);
        let pow_result = pow(prefix.clone(), target_zero.clone());
        println!("Data: {}", pow_result.data);
        println!("Hash: {}", pow_result.hash);
        println!("Nonce: {}", pow_result.nonce);
        println!("Spent time: {}", pow_result.duration);
        assert_eq!(pow_result.data.starts_with(&prefix), true);
        assert_eq!(pow_result.hash.starts_with(&target_zero), true);
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = generate_key_pair().unwrap();
        let message = String::from("Hello, world!");

        let signature = sign_message_rsa(keypair.private_key, message.clone()).unwrap();
        let is_valid = verify_signature_rsa(keypair.public_key, message, signature).unwrap();

        assert!(is_valid, "Signature should be valid");
    }
}
