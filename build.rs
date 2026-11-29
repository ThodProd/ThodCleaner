fn main() {
    println!("cargo:rerun-if-changed=assets/thodcleaner.ico");
    println!("cargo:rerun-if-changed=assets/thodcleaner.rc");
    embed_resource::compile_for("assets/thodcleaner.rc", ["ThodCleaner"], embed_resource::NONE)
        .manifest_required()
        .expect("Windows application resources");
}
