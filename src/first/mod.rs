use std::time::Instant;
use sha2::{Digest, Sha256};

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
}