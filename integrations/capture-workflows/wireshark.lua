if not gui_enabled() or package.config:sub(1, 1) ~= "/" then
    return
end

local function shell_quote(value)
    return "'" .. value:gsub("'", "'\\''") .. "'"
end

local function show(message)
    TextWindow.new("CBOM Lens"):set(message)
end

local function absolute_path(path)
    return path:sub(1, 1) == "/" and not path:find("%z")
end

local function generate(input, listener, side, output)
    if not absolute_path(input) or not absolute_path(output) then
        show("Enter absolute paths for the saved capture and CBOM destination.")
        return
    end
    if listener == "" or listener:find("%z") then
        show("Enter a numeric TCP listener as tcp://IP:PORT, with brackets around an IPv6 address.")
        return
    end
    if side ~= "client-facing" and side ~= "backend" then
        show("Enter client-facing or backend for the TLS side.")
        return
    end

    local hook = os.getenv("CBOM_LENS_CAPTURE_HOOK") or "cbom-lens-capture"
    local lens = os.getenv("CBOM_LENS_CAPTURE_CLI") or "cbom-lens"
    local args = {
        shell_quote(hook), "--cbom-lens", shell_quote(lens), "--format", "capture",
        "--input", shell_quote(input), "--listener", shell_quote(listener),
        "--side", shell_quote(side), "--output", shell_quote(output)
    }
    -- Only interpret the hook's exit status and exact, fixed warnings.
    local opened, pipe = pcall(io.popen, table.concat(args, " ") .. " 2>&1 >/dev/null", "r")
    if not opened or not pipe then
        show("Cannot start the capture hook. Check Wireshark's Lua and shell setup.")
        return
    end
    local warning = pipe:read(1024)
    while pipe:read(1024) do
        warning = nil
    end
    local success, _, status = pipe:close()
    if success then
        if warning == "CBOM written with no matching TLS observations.\n" then
            show("CBOM written to the selected destination. No matching TLS observations.")
        elseif warning == "CBOM written with partial coverage. Some input could not be inspected.\n" then
            show("CBOM written to the selected destination with partial coverage.")
        else
            show("CBOM written to the selected destination.")
        end
    elseif status == 126 or status == 127 then
        show("Cannot run the capture hook. Check the CBOM_LENS_CAPTURE_HOOK setting.")
    else
        show("CBOM Lens could not generate a CBOM. Check both tools, the capture, the TCP listener, and the unused destination.")
    end
end

register_menu("Generate CBOM from Saved Capture", function()
    new_dialog("Generate CBOM from Saved Capture", generate,
        "Saved capture (absolute path)", "TCP listener (tcp://IP:PORT)",
        "TLS side (client-facing or backend)", "CBOM destination (absolute path)")
end, MENU_TOOLS_UNSORTED)
