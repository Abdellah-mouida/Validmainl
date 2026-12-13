use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    println!("ValidMail v{}", validmail::VERSION);
    Ok(())
}
