use std::{fs, path::Path};

use criterion::{Criterion, criterion_group, criterion_main};
use repocontext_core::{PackConfig, pack_repository};

fn synthetic_repository(files: usize) -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    for index in 0..files {
        let directory = repo.path().join(format!("src/mod{:02}", index % 10));
        fs::create_dir_all(&directory).unwrap();
        let body =
            format!("pub fn function_{index}(value: u64) -> u64 {{\n    value + {index}\n}}\n");
        fs::write(directory.join(format!("file_{index:03}.rs")), body).unwrap();
    }
    repo
}

fn write_manifest(root: &Path) {
    fs::write(
        root.join("repocontext.toml"),
        "[pack]\nexclude_patterns = [\"repocontext.toml\"]\n",
    )
    .unwrap();
}

fn pack_benchmark(c: &mut Criterion) {
    let repo = synthetic_repository(200);
    write_manifest(repo.path());
    let source = repo.path().to_str().unwrap().to_owned();

    c.bench_function("pack_repository/200_files", |bencher| {
        bencher
            .iter(|| pack_repository(&source, None, PackConfig::default()).expect("pack succeeds"));
    });
}

criterion_group!(benches, pack_benchmark);
criterion_main!(benches);
