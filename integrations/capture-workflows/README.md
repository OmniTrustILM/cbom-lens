# Generate CBOMs from saved captures and rotated logs

Build the completed-file hook from the checkout. Install or build the matching CBOM Lens CLI.

```sh
mkdir -p build
go build -o build/cbom-lens-capture ./integrations/capture-workflows
go build -o build/cbom-lens ./cmd/cbom-lens
```

The hook accepts one completed, uncompressed pcap or pcapng file with `--format capture`, or a completed Zeek JSON Lines TLS log with `--format zeek`. Choose the responder's numeric TCP listener and the observed `client-facing` or `backend` side. Use brackets around an IPv6 address. Run the hook once per listener and side. Give each run an unused `--output` file in an existing directory on a filesystem that supports hard links. CycloneDX 1.7 is the default. Use `--version 1.6` to select 1.6.

Successful imports write the CBOM at the requested path. Successful runs with partial results or no matching TLS observations also report a fixed warning. Failed imports return nonzero and leave the destination available for retry. The hook keeps packet payloads and raw client data out of its diagnostics and uses the same CBOM evidence and attribution as the [offline TLS importer](https://github.com/OmniTrustILM/cbom-lens/blob/main/docs/site/scanning-sources.md#offline-tls-connection-records).

## Wireshark

On Linux or macOS with Lua support, load [wireshark.lua](wireshark.lua) from a terminal. Set both executable paths if Wireshark's PATH lacks either tool. Set `WIRESHARK` to the location of the Wireshark executable for your installation, such as `/Applications/Wireshark.app/Contents/MacOS/Wireshark` on macOS.

```sh
CBOM_LENS_CAPTURE_HOOK="$PWD/build/cbom-lens-capture" \
CBOM_LENS_CAPTURE_CLI="$PWD/build/cbom-lens" \
"$WIRESHARK" -X "lua_script:$PWD/integrations/capture-workflows/wireshark.lua"
```

Save any changes to the capture, then choose **Tools → Generate CBOM from Saved Capture**. Enter the absolute path of the saved file, the TCP listener, the side, and the absolute path of the new CBOM. The action processes the saved file independently of Wireshark display filters and applies the offline importer's [packet capture limits](../../internal/tlsrecords/README.md#packet-captures). The action reports the result when the import completes. [Wireshark Lua menu documentation](https://www.wireshark.org/docs/wsdg_html_chunked/wslua_menu_example).

## tcpdump rotation

Save this example as an executable `/usr/local/bin/tcpdump-cbom`. Set the tool paths, listener, side and output directory for the capture job.

```sh
#!/bin/sh
set -eu

capture=$1
output_dir=/var/lib/cbom/captures
exec /usr/local/bin/cbom-lens-capture \
  --cbom-lens /usr/local/bin/cbom-lens \
  --format capture --input "$capture" \
  --listener tcp://192.0.2.20:443 --side client-facing \
  --output "$output_dir/${capture##*/}.cbom.json"
```

Add `-z /usr/local/bin/tcpdump-cbom` to your tcpdump job configured with `-C` or `-G`. tcpdump passes the closed file to the callback after rotation. Use unique capture filenames and make the output directory writable by the callback account. For an already completed file, run the script with the file path as its only argument. [tcpdump manual](https://www.man7.org/linux/man-pages/man8/tcpdump.8.html).

## Zeek TLS log rotation

Pass the rotated TLS log to the hook after Zeek closes it and before compression. In a standalone configuration, you can have Zeek write JSON and invoke this executable example at `/usr/local/bin/zeek-cbom`.

```zeek
redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 1hr;
redef Log::default_rotation_postprocessor_cmd = "/usr/local/bin/zeek-cbom";
```

```sh
#!/bin/sh
set -eu

[ "${2-}" = ssl ] || exit 0
rotated_log=$1
output_dir=/var/lib/cbom/zeek
exec /usr/local/bin/cbom-lens-capture \
  --cbom-lens /usr/local/bin/cbom-lens \
  --format zeek --input "$rotated_log" \
  --listener tcp://192.0.2.20:443 --side backend \
  --output "$output_dir/${rotated_log##*/}.cbom.json"
```

Zeek passes the rotated file and original log basename as its first two arguments. The script processes only the `ssl` stream. If you already archive logs, invoke this script from that workflow before compression and keep the archive step in place. Zeek's default postprocessor ignores shell exit status, so use the callback's standard error to monitor failures. [Zeek logging framework](https://docs.zeek.org/en/lts/frameworks/logging.html#log-rotation-and-post-processing).

## Try the sanitized fixtures

Run from the checkout root after building both tools. The Zeek example reads the completed test fixture directly.

```sh
integration="$PWD/integrations/capture-workflows"
scratch=$(mktemp -d)
./build/cbom-lens-capture --cbom-lens "$PWD/build/cbom-lens" --format zeek \
  --input "$integration/testdata/zeek-ssl.log" \
  --listener tcp://192.0.2.20:443 --side backend \
  --output "$scratch/Zeek fixture.cbom.json"

(
  export CBOM_LENS_CAPTURE_HOOK="$PWD/build/cbom-lens-capture"
  export CBOM_LENS_CAPTURE_CLI="$PWD/build/cbom-lens"
  cd "$scratch"
  lua "$integration/testdata/wireshark_test.lua" "$integration/wireshark.lua" \
    "$scratch" "$integration/testdata/saved.pcap"
)
```

The Lua test substitutes Wireshark's menu and dialog APIs and runs the real hook on the sanitized pcap. For a GUI check, launch Wireshark as above and submit the same fixture in the Tools action. Use `tcp://192.0.2.20:443`, either supported side, and a fresh destination.
