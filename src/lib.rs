use pyo3::prelude::*;
use std::fs::File;
use std::io::{self, Read, BufReader};

#[pyfunction]
fn calculate_shannon_entropy(filepath: &str) -> PyResult<f64> {
    let file = File::open(filepath).map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    let mut reader = BufReader::new(file);

    let mut byte_counts = vec![0u64; 256];
    let mut total_bytes = 0u64;
    let mut buffer = [0u8; 65536];

    while let Ok(bytes_read) = reader.read(&mut buffer) {
        if bytes_read == 0 {
            break;
        }
        for &byte in &buffer[..bytes_read] {
            byte_counts[byte as usize] += 1;
        }
        total_bytes += bytes_read as u64;
    }

    if total_bytes == 0 {
        return Ok(0.0);
    }

    let mut entropy = 0.0;
    let total_f64 = total_bytes as f64;

    for &count in &byte_counts {
        if count > 0 {
            let p = count as f64 / total_f64;
            entropy -= p * p.log2();
        }
    }

    Ok(entropy)
}

#[pyfunction]
fn calculate_file_md5(file_path: &str) -> PyResult<String> {
    let mut file = File::open(file_path).map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    
    let mut hasher = md5::Context::new();
    let mut buffer = [0; 65536];
    
    loop {
        let count = file.read(&mut buffer).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if count == 0 { break; }
        hasher.consume(&buffer[..count]);
    }
    
    Ok(format!("{:x}", hasher.compute()))
}

#[pyfunction]
fn calculate_sha256(file_path: &str) -> PyResult<String> {
    let mut file = File::open(file_path).map_err(|e| io::Error::new(io::ErrorKind::NotFound, e))?;
    
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buffer = [0; 8192];

    loop {
        let count = file.read(&mut buffer).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if count == 0 { break; }
        <sha2::Sha256 as sha2::Digest>::update(&mut hasher, &buffer[..count]);
    }

    Ok(hex::encode(<sha2::Sha256 as sha2::Digest>::finalize(hasher)))
}

#[pymodule]
fn scan_engine(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(calculate_shannon_entropy, m)?)?;
    m.add_function(wrap_pyfunction!(calculate_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(calculate_file_md5, m)?)?;
    Ok(())
}
