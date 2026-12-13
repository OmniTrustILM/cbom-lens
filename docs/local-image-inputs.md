# Local image inputs

The local image walker accepts a path to an OCI image-layout directory, an OCI layout archived as a tar, or a saved image tar with a top-level `manifest.json`. Tar archives can also be gzip-compressed. Archive metadata starts at the archive root. When an archive contains both an OCI layout and a saved-image manifest, the walker uses the OCI layout.

See [local image layouts and archives](site/scanning-sources.md#local-image-layouts-and-archives) for CLI and YAML examples.

Both entry points accept two optional selectors.

- `reference` in YAML or `--reference` on the command line for an exact reference from the layout annotations or the saved archive's tags. An OCI input also accepts a full descriptor digest. A saved archive accepts the full configuration digest. A digest-qualified repository can select an image when the same repository is present in the input.
- `platform` in YAML or `--platform` on the command line in `os/architecture` or `os/architecture/variant` form, for example `linux/amd64` or `linux/arm64/v8`. Omitting the variant allows any variant of that architecture.

The selectors must resolve to one image. If multiple images match, add a reference, a platform, or both. Selection uses the contents of the input and works the same on every scanner host.

The walker reads layers in base-to-top order. Deletions and opaque directories remove lower-layer files, and replacements determine which paths remain visible. Regular files and eligible ZIP members use the existing file detectors. Image links and special files can replace a lower entry and appear as exclusions in scan coverage. The reader never follows image or archive links. All layer names stay in a virtual image filesystem.

Occurrence locations carry the in-image path. `origin.digest` contains the verified OCI manifest digest when available, `origin.configDigest` contains the image configuration digest, and `origin.layerDiffID` identifies the supplying uncompressed layer. `origin.platform` identifies the selected platform. A saved archive with only `manifest.json` supplies the configuration digest. The local input's host path stays out of occurrence locations.

The reader operates offline and uses a temporary snapshot for the detector inputs. It supports plain, gzip-compressed and Zstandard-compressed tar layers. It checks descriptor sizes and digests, including layer DiffIDs, before yielding files to the detectors. A tar archive can be up to 8 GiB before and after decompression. The selected image can contain up to 512 layers, with 8 GiB limits on total encoded and decoded layer bytes. Additional limits bound metadata, archive entries, layer entries, and filesystem paths. Image archives and layers must use non-sparse tar entries. The file detectors read files up to 10 MiB.
