//! Consumer-owned repository extension composition.
//!
//! Standard repository workflows execute through the installed `template`
//! binary. This crate compiles only the guarded local `x` registry.

use std::process::ExitCode;

pub mod extensions;

/// Run the guarded repository-specific extension surface.
#[must_use = "return the extension command's exit status from the process entry point"]
pub fn run() -> ExitCode {
  template_stask::run_with_extensions(extensions::commands())
}

#[cfg(test)]
mod tests {
  use strict_test_support::PredicateFailure;
  use strict_test_support::ensure_that;
  use template_core::cli::command::CommandSurface;

  use super::extensions;

  /// Complete local registry construction outcome retained by the composition test.
  type RegistryOutcome = template_stask::RegistryResult<()>;

  #[test]
  fn extension_registry_exposes_only_the_local_x_router() -> Result<(), Box<PredicateFailure<RegistryOutcome>>> {
    ensure_that(
      extensions::commands(),
      "the local registry must retain its identity, sole x extension surface, and help description",
      |observed| {
        matches!(*observed, Ok(ref command_set)
        if command_set.name() == "cargo-dupes extensions"
          && matches!(command_set.descriptors().as_slice(), &[descriptor]
            if descriptor.name() == "x" && descriptor.surface() == CommandSurface::StaskExtension
              && descriptor.description() == "Run a repository-specific extension command"))
      },
    )
    .map(drop)
    .map_err(Box::new)
  }
}
