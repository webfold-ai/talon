//! Print the OpenAPI document. The committed copy under `docs/` is checked
//! against this output by the crate's tests.

fn main() {
    let document = talon_mail_api::openapi();
    println!("{}", serde_json::to_string_pretty(&document).unwrap());
}
