//! A program without its name builds and runs as before, so nothing else notices when
//! the call in `build.rs` is lost.

use cortexkit_windows_program_info::{check_program, Program};

#[test]
fn windows_shows_the_name_version_and_icon() {
    check_program(
        env!("CARGO_BIN_EXE_ck-insula").as_ref(),
        &Program {
            file: "ck-insula",
            description: "Usage Limits",
            version: env!("CARGO_PKG_VERSION"),
        },
    )
    .unwrap_or_else(|wrong| panic!("{wrong}"));
}
