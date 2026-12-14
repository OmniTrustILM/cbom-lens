"""Guard the real Lens process and validate its CBOM with independent schemas."""

import errno
import json
import os
from pathlib import Path
import socket
import sys


def run(address, expected_uid, receipt, lens, *args):
    if os.getuid() != int(expected_uid) or os.geteuid() != int(expected_uid):
        raise SystemExit("Lens guard started with an unexpected user ID")
    if args != ("run", "--config", "-"):
        raise SystemExit("Lens guard did not receive the offline scan command")

    host, port = address.split(":")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as canary:
        canary.settimeout(2)
        result = canary.connect_ex((host, int(port)))
    if result not in (errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.ECONNREFUSED):
        raise SystemExit(f"unexpected network canary result: {errno.errorcode.get(result, result)}")

    with Path(receipt).open("a", encoding="utf-8") as proof:
        proof.write("blocked\n")
    os.execv(lens, [lens, *args])


def validate(schema_dir, artifact, version):
    from jsonschema import Draft7Validator, RefResolver

    class VendoredResolver(RefResolver):
        def resolve_remote(self, uri):
            raise ValueError(f"schema reference is not vendored: {uri}")

    schema_dir = Path(schema_dir)
    documents = [json.loads(path.read_bytes()) for path in schema_dir.glob("*.schema.json")]
    schemas = {document["$id"]: document for document in documents}
    definition = schemas[f"http://cyclonedx.org/schema/bom-{version}.schema.json"]
    resolver = VendoredResolver.from_schema(definition, store=schemas)
    document = json.loads(Path(artifact).read_bytes())
    Draft7Validator(definition, resolver=resolver).validate(document)
    if document["specVersion"] != version:
        raise SystemExit(f"CBOM specifies version {document['specVersion']}, expected {version}")


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "run":
        run(*args)
    elif command == "validate":
        validate(*args)
    else:
        raise SystemExit("unknown offline Lens test command")
