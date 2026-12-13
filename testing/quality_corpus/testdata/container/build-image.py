#!/usr/bin/env python3
"""Write a deterministic, loadable scratch image with no external inputs."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def archive(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, data in files.items():
            entry = tarfile.TarInfo(path)
            entry.mode = 0o644
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def descriptor(kind, data):
    return {"mediaType": kind, "digest": digest(data), "size": len(data)}


def blob(data):
    return "blobs/sha256/" + hashlib.sha256(data).hexdigest()


def scratch_image(spec, fixture):
    layer = archive({spec["imagePath"].removeprefix("/"): fixture})
    platform = {"os": "linux", "architecture": spec["architecture"]}
    config = json_bytes({
        **platform,
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [digest(layer)]},
        "history": [{"created_by": "COPY public fixture into scratch"}],
    })
    manifest_type = "application/vnd.oci.image.manifest.v1+json"
    manifest = json_bytes({
        "schemaVersion": 2,
        "mediaType": manifest_type,
        "config": descriptor("application/vnd.oci.image.config.v1+json", config),
        "layers": [descriptor("application/vnd.oci.image.layer.v1.tar", layer)],
    })
    index = json_bytes({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            **descriptor(manifest_type, manifest),
            "platform": platform,
            "annotations": {
                "io.containerd.image.name": spec["reference"],
                "org.opencontainers.image.ref.name": spec["reference"].split(":")[-1],
            },
        }],
    })
    docker_manifest = json_bytes([{
        "Config": blob(config),
        "RepoTags": [spec["reference"]],
        "Layers": [blob(layer)],
    }])
    image = archive({
        "oci-layout": json_bytes({"imageLayoutVersion": "1.0.0"}),
        "index.json": index,
        "manifest.json": docker_manifest,
        blob(config): config,
        blob(manifest): manifest,
        blob(layer): layer,
    })
    return image, {
        "layerDiffId": digest(layer),
        "imageId": digest(config),
        "manifestDigest": digest(manifest),
        "archiveSha256": digest(image),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    base = Path(__file__).parent
    spec = json.loads((base / "image.json").read_bytes())
    fixture = (base / spec["fixture"]).read_bytes()
    if digest(fixture) != "sha256:" + spec["fixtureSha256"]:
        parser.error("public fixture checksum mismatch")
    image, actual = scratch_image(spec, fixture)
    if any(spec[key] != value for key, value in actual.items()):
        parser.error("scratch image digest mismatch")
    with args.output.open("xb") as output:
        output.write(image)


if __name__ == "__main__":
    main()
