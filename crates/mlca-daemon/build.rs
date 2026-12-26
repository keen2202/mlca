use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir
        .join("..")
        .join("..")
        .join("web")
        .join("pwa-client")
        .join("dist");

    println!("cargo:rerun-if-changed={}", dist_dir.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let out_file = out_dir.join("embedded_web_assets.rs");
    let mut f = File::create(&out_file).expect("failed to create embedded_web_assets.rs");

    writeln!(f, "pub fn load_embedded_assets() -> mlca_authn_web::StaticAssetStore {{").unwrap();
    writeln!(f, "    #[allow(unused_mut)]").unwrap();
    writeln!(f, "    let mut store = mlca_authn_web::StaticAssetStore::new();").unwrap();

    if dist_dir.is_dir() {
        let mut files = Vec::new();
        collect_files(&dist_dir, &dist_dir, &mut files);
        files.sort();
        for (rel, abs) in files {
            println!("cargo:rerun-if-changed={}", abs.display());
            let ct = guess_content_type(&rel);
            let abs_str = abs.to_string_lossy().replace('\\', "/");
            writeln!(
                f,
                "    store.insert({rel:?}, {ct:?}, include_bytes!({abs_str:?}).to_vec());"
            )
            .unwrap();
        }
    }

    writeln!(f, "    store").unwrap();
    writeln!(f, "}}").unwrap();
}

fn collect_files(root: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

fn guess_content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".json") || path.ends_with(".webmanifest") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else if path.ends_with(".ico") {
        "image/x-icon"
    } else {
        "application/octet-stream"
    }
}
