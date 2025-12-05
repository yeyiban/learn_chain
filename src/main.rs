mod first;

fn main() {
    let prefix = String::from("yeyiban");
    let pow_result = first::pow(prefix, first::target_zero(6));
    println!("Data: {}", pow_result.data);
    println!("Hash: {}", pow_result.hash);
    println!("Nonce: {}", pow_result.nonce);
    println!("Spent time: {}", pow_result.duration);
}
