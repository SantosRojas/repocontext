use std::{fs, path::Path};

use criterion::{Criterion, criterion_group, criterion_main};
use repocontext_core::{
    PackConfig, PackOverrides, SearchMode, SearchOptions, build_index, get_files_with_index,
    search_repository,
};

fn synthetic_repository(files: usize) -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    for index in 0..files {
        let directory = repo.path().join(format!("src/mod{:02}", index % 10));
        fs::create_dir_all(&directory).unwrap();
        let body =
            format!("pub fn function_{index}(value: u64) -> u64 {{\n    value + {index}\n}}\n");
        fs::write(directory.join(format!("file_{index:03}.rs")), body).unwrap();
    }
    // Add a file with "needle" for search to find
    fs::write(repo.path().join("target.txt"), "needle\n").unwrap();
    repo
}

fn write_manifest(root: &Path) {
    fs::write(
        root.join("repocontext.toml"),
        "[pack]\nexclude_patterns = [\"repocontext.toml\"]\n",
    )
    .unwrap();
}

fn search_benchmark(c: &mut Criterion) {
    let repo = synthetic_repository(200);
    write_manifest(repo.path());
    let source = repo.path().to_str().unwrap().to_owned();

    let overrides = PackOverrides::default();

    // Benchmark search without index (walk)
    c.bench_function("search_repository/walk/200_files", |bencher| {
        bencher.iter(|| {
            search_repository(
                &source,
                None,
                overrides.clone(),
                SearchOptions {
                    query: "needle".into(),
                    max_results: 100,
                    mode: SearchMode::Content,
                    ..SearchOptions::default()
                },
            )
            .expect("search succeeds")
        });
    });

    // Build index first
    let config = PackConfig::default();
    build_index(repo.path(), &config).expect("index build succeeds");

    // Benchmark search with index
    c.bench_function("search_repository/index/200_files", |bencher| {
        bencher.iter(|| {
            search_repository(
                &source,
                None,
                overrides.clone(),
                SearchOptions {
                    query: "needle".into(),
                    max_results: 100,
                    mode: SearchMode::Content,
                    use_index: true,
                    ..SearchOptions::default()
                },
            )
            .expect("search succeeds")
        });
    });

    // Benchmark get_files_with_index directly (index load + validation)
    c.bench_function("get_files_with_index/load_valid/200_files", |bencher| {
        bencher.iter(|| {
            get_files_with_index(repo.path(), &config, true).expect("get files with index succeeds")
        });
    });
}

criterion_group!(benches, search_benchmark);
criterion_main!(benches);
