str_newtype! {
    /// A recipe identifier. Newtyped so API positions can't be
    /// confused with package names or arbitrary strings.
    RecipeName,
    /// A built-package identifier as it appears in the stage repo.
    /// Conventionally "name/subpkg" (matching `pkg-format`'s
    /// `Deps::requires` key shape) but kept opaque here.
    PackageName,
}
