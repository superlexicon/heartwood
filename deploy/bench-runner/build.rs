fn main() {
    println!("cargo:rustc-link-search=native=/opt/homebrew/Cellar/mariadb/12.1.2/lib");
    println!("cargo:rustc-link-search=native=/opt/homebrew/lib");
    println!("cargo:rustc-link-lib=mariadb");
    println!("cargo:rustc-link-arg=-Wl,-rpath,/opt/homebrew/Cellar/mariadb/12.1.2/lib");
}
