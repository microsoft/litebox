// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Reading an OCI image from a local OCI image layout archive.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::io::{Read, Seek, SeekFrom};

use anyhow::{Context, bail, ensure};
use oci_client::client::{Config, ImageLayer};
use oci_client::manifest::{
    IMAGE_CONFIG_MEDIA_TYPE, IMAGE_DOCKER_CONFIG_MEDIA_TYPE, IMAGE_MANIFEST_LIST_MEDIA_TYPE,
    IMAGE_MANIFEST_MEDIA_TYPE, OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE,
};
use oci_spec::image::{
    Arch, Descriptor, Digest, DigestAlgorithm, ImageConfiguration, ImageIndex, ImageManifest,
    OciLayout, Os,
};
use sha2::{Digest as _, Sha256};

use super::LAYER_MEDIA_TYPES;
use crate::CliTargetArch;

/// The version of the image layout that `oci-layout` must declare.
const IMAGE_LAYOUT_VERSION: &str = "1.0.0";
/// The schema version that image indexes and manifests must declare.
const SCHEMA_VERSION: u32 = 2;

/// Return the config and the layers, in order, of the image for
/// linux/`target_arch` in the OCI image layout archive that `reader` reads.
/// Of the archive's files, only `oci-layout`, `index.json` and the blobs that
/// the search for the image visits are read.
pub(super) fn read(
    reader: impl Read + Seek,
    target_arch: CliTargetArch,
    verbose: bool,
) -> anyhow::Result<(Config, Vec<ImageLayer>)> {
    let mut layout = Layout::new(reader)?;
    let oci_layout = OciLayout::from_reader(layout.file("oci-layout")?.as_slice())
        .context("invalid oci-layout file")?;
    ensure!(
        oci_layout.image_layout_version() == IMAGE_LAYOUT_VERSION,
        "unsupported image layout version {}",
        oci_layout.image_layout_version()
    );
    let index = ImageIndex::from_reader(layout.file("index.json")?.as_slice())
        .context("invalid index.json")?;
    check_schema_version("index.json", index.schema_version())?;
    let images = layout.find_images(index.manifests(), target_arch)?;
    let image = match images.as_slice() {
        [image] => image,
        [] => bail!("no image for linux/{}", target_arch.name()),
        _ => bail!(
            "several images for linux/{}: {}",
            target_arch.name(),
            images
                .iter()
                .map(|image| image.digest.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    if verbose {
        eprintln!("  Selected manifest {}", image.digest);
    }

    let layers = image
        .manifest
        .layers()
        .iter()
        .map(|descriptor| {
            let media_type = descriptor.media_type().to_string();
            ensure!(
                LAYER_MEDIA_TYPES.contains(&media_type.as_str()),
                "layer {} has unsupported media type {media_type}",
                descriptor.digest()
            );
            Ok(ImageLayer::new(layout.blob(descriptor)?, media_type, None))
        })
        .collect::<anyhow::Result<_>>()?;
    let config = Config::new(
        image.config.clone(),
        image.manifest.config().media_type().to_string(),
        None,
    );
    Ok((config, layers))
}

/// Check that `what`, an image index or manifest, declares [`SCHEMA_VERSION`].
fn check_schema_version(what: impl Display, version: u32) -> anyhow::Result<()> {
    ensure!(
        version == SCHEMA_VERSION,
        "{what} has schema version {version}, expected {SCHEMA_VERSION}"
    );
    Ok(())
}

/// An image manifest found for the target platform.
struct Image {
    digest: Digest,
    manifest: ImageManifest,
    config: Vec<u8>,
}

/// The regular files of an OCI image layout archive, read from it on demand.
struct Layout<R> {
    reader: R,
    /// The offset in the archive and the size of each file, by its name in the layout.
    files: BTreeMap<String, (u64, u64)>,
}

impl<R: Read + Seek> Layout<R> {
    /// Index the regular files of the tar archive that `reader` reads, without
    /// reading their contents.
    fn new(mut reader: R) -> anyhow::Result<Self> {
        let archive_size = reader
            .seek(SeekFrom::End(0))
            .context("cannot seek in the archive")?;
        reader.rewind().context("cannot seek in the archive")?;
        let mut files = BTreeMap::new();
        for entry in tar::Archive::new(&mut reader)
            .entries_with_seek()
            .context("not a tar archive")?
        {
            let entry = entry.context("malformed tar archive")?;
            let entry_type = entry.header().entry_type();
            let is_sparse = entry_type.is_gnu_sparse();
            if !(entry_type.is_file() || entry_type.is_contiguous() || is_sparse) {
                continue;
            }
            let Some(name) = layout_name(&entry.path_bytes())? else {
                continue;
            };
            // A sparse file's contents are not stored contiguously.
            ensure!(
                !is_sparse,
                "{name} is a sparse file, which is not supported"
            );
            let (offset, size) = (entry.raw_file_position(), entry.size());
            ensure!(
                offset
                    .checked_add(size)
                    .is_some_and(|end| end <= archive_size),
                "{name} extends past the end of the archive"
            );
            ensure!(
                files.insert(name.clone(), (offset, size)).is_none(),
                "duplicate entry {name}"
            );
        }
        Ok(Self { reader, files })
    }

    /// The offset and size of the file `name`.
    fn entry(&self, name: &str) -> anyhow::Result<(u64, u64)> {
        self.files
            .get(name)
            .copied()
            .with_context(|| format!("{name} is missing"))
    }

    /// The contents of the file `name`.
    fn file(&mut self, name: &str) -> anyhow::Result<Vec<u8>> {
        let (offset, size) = self.entry(name)?;
        let mut contents = vec![0; usize::try_from(size)?];
        self.reader
            .seek(SeekFrom::Start(offset))
            .and_then(|_| self.reader.read_exact(&mut contents))
            .with_context(|| format!("failed to read {name}"))?;
        Ok(contents)
    }

    /// Return the blob `descriptor` names, after checking its size and digest.
    fn blob(&mut self, descriptor: &Descriptor) -> anyhow::Result<Vec<u8>> {
        let digest = descriptor.digest();
        ensure!(
            *digest.algorithm() == DigestAlgorithm::Sha256,
            "blob {digest} has an unsupported digest algorithm"
        );
        // The digest is validated as lowercase hex, so this names a file in the layout.
        let name = format!("blobs/sha256/{}", digest.digest());
        let (_, size) = self.entry(&name)?;
        ensure!(
            size == descriptor.size(),
            "blob {digest} has {size} bytes, expected {}",
            descriptor.size()
        );
        let data = self.file(&name)?;
        ensure!(
            format!("{:x}", Sha256::digest(&data)) == digest.digest(),
            "blob {digest} does not match its digest"
        );
        Ok(data)
    }

    /// The image manifests for linux/`target_arch` that `descriptors` list,
    /// directly or through nested image indexes, each once.
    fn find_images(
        &mut self,
        descriptors: &[Descriptor],
        target_arch: CliTargetArch,
    ) -> anyhow::Result<Vec<Image>> {
        let is_target = |os: &Os, architecture: &Arch| {
            *os == Os::Linux && *architecture == target_arch.oci_arch()
        };
        let mut images: Vec<Image> = Vec::new();
        // The descriptors yet to visit, the next last, so that each index's
        // descriptors are visited in order, before those after the index.
        let mut pending: Vec<Descriptor> = descriptors.iter().rev().cloned().collect();
        // Blobs are checked against their digests, so a digest names one index.
        let mut indexes = HashSet::new();
        while let Some(descriptor) = pending.pop() {
            let digest = descriptor.digest();
            let platform = descriptor.platform().as_ref();
            if platform.is_some_and(|platform| !is_target(platform.os(), platform.architecture())) {
                continue;
            }
            match descriptor.media_type().to_string().as_str() {
                OCI_IMAGE_INDEX_MEDIA_TYPE | IMAGE_MANIFEST_LIST_MEDIA_TYPE => {
                    if !indexes.insert(digest.clone()) {
                        continue;
                    }
                    let index = ImageIndex::from_reader(self.blob(&descriptor)?.as_slice())
                        .with_context(|| format!("invalid image index {digest}"))?;
                    check_schema_version(
                        format_args!("image index {digest}"),
                        index.schema_version(),
                    )?;
                    pending.extend(index.manifests().iter().rev().cloned());
                }
                OCI_IMAGE_MEDIA_TYPE | IMAGE_MANIFEST_MEDIA_TYPE => {
                    // An image found is for the target, whichever descriptor lists it.
                    if images.iter().any(|image| image.digest == *digest) {
                        continue;
                    }
                    let manifest = ImageManifest::from_reader(self.blob(&descriptor)?.as_slice())
                        .with_context(|| format!("invalid manifest {digest}"))?;
                    check_schema_version(
                        format_args!("manifest {digest}"),
                        manifest.schema_version(),
                    )?;
                    // Other config media types mark artifacts, not images.
                    if !matches!(
                        manifest.config().media_type().to_string().as_str(),
                        IMAGE_CONFIG_MEDIA_TYPE | IMAGE_DOCKER_CONFIG_MEDIA_TYPE
                    ) {
                        continue;
                    }
                    let config = self.blob(manifest.config())?;
                    let image_config = ImageConfiguration::from_reader(config.as_slice())
                        .with_context(|| format!("invalid config of manifest {digest}"))?;
                    let (os, architecture) = (image_config.os(), image_config.architecture());
                    if !is_target(os, architecture) {
                        // A descriptor without a platform, as buildah writes,
                        // leaves it to the config.
                        ensure!(
                            platform.is_none(),
                            "manifest {digest} is listed for linux/{}, but its config is for \
                             {os}/{architecture}",
                            target_arch.name()
                        );
                        continue;
                    }
                    images.push(Image {
                        digest: digest.clone(),
                        manifest,
                        config,
                    });
                }
                _ => {}
            }
        }
        Ok(images)
    }
}

/// The name in the layout of a file that the archive names `path`: `path`
/// without empty or `.` components, so that `./index.json` names
/// `index.json`. `None` if `path` is not UTF-8, as no layout file's name is.
/// An absolute `path`, or one with a `..` component, is an error.
fn layout_name(path: &[u8]) -> anyhow::Result<Option<String>> {
    let Ok(path) = std::str::from_utf8(path) else {
        return Ok(None);
    };
    ensure!(!path.starts_with('/'), "entry {path} has an absolute name");
    let mut components = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => bail!("entry {path} has a `..` component"),
            component => components.push(component),
        }
    }
    Ok(Some(components.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_client::manifest::IMAGE_LAYER_MEDIA_TYPE;

    /// A descriptor of `data`, as JSON.
    fn descriptor(media_type: &str, data: &[u8], platform: Option<&str>) -> String {
        let platform = platform.map_or(String::new(), |platform| {
            let (os, architecture) = platform.split_once('/').unwrap();
            format!(r#","platform":{{"os":"{os}","architecture":"{architecture}"}}"#)
        });
        format!(
            r#"{{"mediaType":"{media_type}","digest":"sha256:{:x}","size":{}{platform}}}"#,
            Sha256::digest(data),
            data.len()
        )
    }

    fn index(manifests: &[String]) -> Vec<u8> {
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{OCI_IMAGE_INDEX_MEDIA_TYPE}","manifests":[{}]}}"#,
            manifests.join(",")
        )
        .into_bytes()
    }

    /// An image for `platform` (`OS/ARCH`) with one layer: its manifest, config and layer.
    fn image(platform: &str, layer: &[u8]) -> [Vec<u8>; 3] {
        let (os, architecture) = platform.split_once('/').unwrap();
        let config = format!(
            r#"{{"architecture":"{architecture}","os":"{os}","rootfs":{{"type":"layers","diff_ids":[]}}}}"#
        )
        .into_bytes();
        let manifest = format!(
            r#"{{"schemaVersion":2,"mediaType":"{OCI_IMAGE_MEDIA_TYPE}","config":{},"layers":[{}]}}"#,
            descriptor(IMAGE_CONFIG_MEDIA_TYPE, &config, None),
            descriptor(IMAGE_LAYER_MEDIA_TYPE, layer, None),
        )
        .into_bytes();
        [manifest, config, layer.to_vec()]
    }

    /// An image layout archive with `index.json` and `blobs`, each stored under its digest.
    fn layout(index_json: &[u8], blobs: &[&[u8]]) -> Vec<u8> {
        layout_named("./index.json", index_json, blobs)
    }

    /// [`layout`], with `index.json` named `index_name` in the archive.
    fn layout_named(index_name: &str, index_json: &[u8], blobs: &[&[u8]]) -> Vec<u8> {
        let files = blobs
            .iter()
            .map(|blob| (format!("blobs/sha256/{:x}", Sha256::digest(blob)), *blob));
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in [
            (
                "oci-layout".to_owned(),
                &br#"{"imageLayoutVersion":"1.0.0"}"#[..],
            ),
            (index_name.to_owned(), index_json),
        ]
        .into_iter()
        .chain(files)
        {
            let mut header = tar::Header::new_ustar();
            // `append_data` would reject `..` components and absolute names.
            header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, data).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn read_riscv64(archive: &[u8]) -> anyhow::Result<(Config, Vec<ImageLayer>)> {
        read(std::io::Cursor::new(archive), CliTargetArch::Riscv64, false)
    }

    fn read_error(archive: &[u8]) -> String {
        let Err(error) = read_riscv64(archive) else {
            panic!("read an invalid archive");
        };
        format!("{error:#}")
    }

    #[test]
    fn selects_target_image_in_nested_index() {
        let riscv64 = image("linux/riscv64", b"riscv64 layer");
        let amd64 = image("linux/amd64", b"amd64 layer");
        let attestation = image("unknown/unknown", b"attestation");
        let nested = index(&[
            descriptor(OCI_IMAGE_MEDIA_TYPE, &amd64[0], Some("linux/amd64")),
            descriptor(
                OCI_IMAGE_MEDIA_TYPE,
                &attestation[0],
                Some("unknown/unknown"),
            ),
            descriptor(OCI_IMAGE_MEDIA_TYPE, &riscv64[0], Some("linux/riscv64")),
        ]);
        let index_json = index(&[descriptor(OCI_IMAGE_INDEX_MEDIA_TYPE, &nested, None)]);
        let mut blobs = vec![&nested[..]];
        blobs.extend(
            riscv64
                .iter()
                .chain(&amd64)
                .chain(&attestation)
                .map(Vec::as_slice),
        );
        let archive = layout(&index_json, &blobs);

        let (config, layers) = read_riscv64(&archive).unwrap();
        assert_eq!(config.data, riscv64[1]);
        assert_eq!(config.media_type, IMAGE_CONFIG_MEDIA_TYPE);
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].data, &b"riscv64 layer"[..]);
        assert_eq!(layers[0].media_type, IMAGE_LAYER_MEDIA_TYPE);
    }

    #[test]
    fn selects_manifest_without_platform_by_config() {
        let riscv64 = image("linux/riscv64", b"riscv64 layer");
        let amd64 = image("linux/amd64", b"amd64 layer");
        let index_json = index(&[
            descriptor(OCI_IMAGE_MEDIA_TYPE, &amd64[0], None),
            descriptor(OCI_IMAGE_MEDIA_TYPE, &riscv64[0], None),
        ]);
        let blobs: Vec<_> = riscv64.iter().chain(&amd64).map(Vec::as_slice).collect();
        let archive = layout(&index_json, &blobs);

        let (config, _) = read_riscv64(&archive).unwrap();
        assert_eq!(config.data, riscv64[1]);
    }

    #[test]
    fn rejects_blob_not_matching_its_digest() {
        let [manifest, config, layer] = image("linux/riscv64", b"riscv64 layer");
        let index_json = index(&[descriptor(OCI_IMAGE_MEDIA_TYPE, &manifest, None)]);
        let mut archive = layout(&index_json, &[&manifest, &config, &layer]);
        // Corrupt the layer in place, keeping its size.
        let start = archive
            .windows(layer.len())
            .position(|window| window == layer)
            .unwrap();
        archive[start] ^= 1;

        let error = read_error(&archive);
        assert!(error.contains("does not match its digest"), "{error}");
    }

    #[test]
    fn rejects_archive_without_target_platform() {
        let amd64 = image("linux/amd64", b"amd64 layer");
        let index_json = index(&[descriptor(
            OCI_IMAGE_MEDIA_TYPE,
            &amd64[0],
            Some("linux/amd64"),
        )]);
        let blobs: Vec<_> = amd64.iter().map(Vec::as_slice).collect();
        let archive = layout(&index_json, &blobs);

        assert_eq!(read_error(&archive), "no image for linux/riscv64");
    }

    #[test]
    fn rejects_config_contradicting_its_descriptors_platform() {
        let amd64 = image("linux/amd64", b"amd64 layer");
        let index_json = index(&[descriptor(
            OCI_IMAGE_MEDIA_TYPE,
            &amd64[0],
            Some("linux/riscv64"),
        )]);
        let blobs: Vec<_> = amd64.iter().map(Vec::as_slice).collect();

        let error = read_error(&layout(&index_json, &blobs));
        assert!(
            error.contains("is listed for linux/riscv64, but its config is for linux/amd64"),
            "{error}"
        );
    }

    #[test]
    fn rejects_indexes_and_manifests_of_other_schema_versions() {
        let version_1 = |json: &[u8]| {
            String::from_utf8(json.to_vec())
                .unwrap()
                .replace(r#""schemaVersion":2"#, r#""schemaVersion":1"#)
                .into_bytes()
        };
        let [manifest, config, layer] = image("linux/riscv64", b"riscv64 layer");
        let manifest_1 = version_1(&manifest);
        let nested_1 = version_1(&index(&[descriptor(OCI_IMAGE_MEDIA_TYPE, &manifest, None)]));
        let cases = [
            (
                version_1(&index(&[descriptor(OCI_IMAGE_MEDIA_TYPE, &manifest, None)])),
                None,
                "index.json",
            ),
            (
                index(&[descriptor(OCI_IMAGE_INDEX_MEDIA_TYPE, &nested_1, None)]),
                Some(&nested_1),
                "image index",
            ),
            (
                index(&[descriptor(OCI_IMAGE_MEDIA_TYPE, &manifest_1, None)]),
                Some(&manifest_1),
                "manifest",
            ),
        ];
        for (index_json, listed, what) in cases {
            let mut blobs = vec![&manifest[..], &config, &layer];
            blobs.extend(listed.map(Vec::as_slice));
            let error = read_error(&layout(&index_json, &blobs));
            assert!(
                error.starts_with(what) && error.contains("has schema version 1, expected 2"),
                "{error}"
            );
        }
    }

    #[test]
    fn rejects_absolute_names_and_dot_dot_components() {
        let [manifest, config, layer] = image("linux/riscv64", b"riscv64 layer");
        let index_json = index(&[descriptor(OCI_IMAGE_MEDIA_TYPE, &manifest, None)]);
        for (name, expected) in [
            ("../index.json", "entry ../index.json has a `..` component"),
            ("/index.json", "entry /index.json has an absolute name"),
        ] {
            let archive = layout_named(name, &index_json, &[&manifest, &config, &layer]);
            assert_eq!(read_error(&archive), expected);
        }
    }

    #[test]
    fn rejects_sparse_files() {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_path("index.json").unwrap();
        header.set_size(0);
        header.as_gnu_mut().unwrap().set_real_size(0);
        header.set_cksum();
        let mut builder = tar::Builder::new(Vec::new());
        builder.append(&header, &[][..]).unwrap();

        assert_eq!(
            read_error(&builder.into_inner().unwrap()),
            "index.json is a sparse file, which is not supported"
        );
    }
}
