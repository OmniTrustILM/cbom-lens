local plugin, scratch, fixture = table.unpack(arg)
local listener = "tcp://192.0.2.20:443"
local menu_action, submit, message

function gui_enabled()
    return false
end

dofile(plugin)

MENU_TOOLS_UNSORTED = 1

function gui_enabled()
    return true
end

function register_menu(name, callback, group)
    assert(name == "Generate CBOM from Saved Capture")
    assert(group == MENU_TOOLS_UNSORTED)
    menu_action = callback
end

function new_dialog(_, callback, ...)
    local fields = {...}
    assert(#fields == 4)
    assert(fields[1]:find("Saved capture", 1, true))
    assert(fields[2]:find("TCP listener", 1, true))
    assert(fields[3]:find("client-facing or backend", 1, true))
    assert(fields[4]:find("CBOM destination", 1, true))
    submit = callback
end

TextWindow = {
    new = function(title)
        assert(title == "CBOM Lens")
        return {
            set = function(_, text)
                message = text
            end
        }
    end
}

local function read(path)
    local file = assert(io.open(path, "rb"))
    local data = assert(file:read("*a"))
    assert(file:close())
    return data
end

local function write(path, data)
    local file = assert(io.open(path, "wb"))
    assert(file:write(data))
    assert(file:close())
end

local function assert_absent(path)
    local file = io.open(path, "rb")
    if file then
        file:close()
        error("Unexpected file created")
    end
end

local function assert_private(text)
    for _, needle in ipairs({"fixture-private", "198.51.100.96", "192.0.2.21", scratch}) do
        assert(not text:find(needle, 1, true), "Unexpected fixture data in the result")
    end
end

dofile(plugin)
assert(menu_action)
menu_action()
assert(submit)

local input = scratch .. "/fixture-private capture'; touch shell-marker; # $(touch shell-marker) $HOME.pcap"
local capture = read(fixture)
write(input, capture)
for _, side in ipairs({"client-facing", "backend"}) do
    local output = scratch .. "/CBOM '" .. side .. "' $(touch shell-marker) $HOME.json"
    submit(input, listener, side, output)
    assert(message == "CBOM written to the selected destination.")
    local cbom = read(output)
    local evidence_side = side == "backend" and "server-facing" or side
    assert(cbom:find(listener, 1, true))
    assert(cbom:find('\\"side\\":\\"' .. evidence_side .. '\\"', 1, true))
    assert_private(cbom)

    submit(input, listener, side, output)
    assert(message:find("unused destination", 1, true))
    assert(read(output) == cbom)
end

local no_match_output = scratch .. "/CBOM no match.json"
submit(input, "tcp://192.0.2.30:443", "backend", no_match_output)
assert(message == "CBOM written to the selected destination. No matching TLS observations.")
assert_private(read(no_match_output))

local output = scratch .. "/CBOM failure.json"
submit("relative.pcap", listener, "backend", output)
assert(message:find("absolute paths", 1, true))
submit(input, listener, "fixture-private invalid side", output)
assert(message:find("client-facing or backend", 1, true))
submit(scratch .. "/fixture-private missing file.pcap", listener, "backend", output)
assert(message:find("could not generate", 1, true))
assert_private(message)
write(input, capture:sub(1, 4))
submit(input, listener, "backend", output)
assert(message:find("could not generate", 1, true))
assert_private(message)
assert_absent(output)

write(input, capture .. "fixture-private-truncated-packet")
submit(input, listener, "backend", output)
assert(message == "CBOM written to the selected destination with partial coverage.")
assert_private(read(output))

local getenv = os.getenv
os.getenv = function(name)
    if name == "CBOM_LENS_CAPTURE_HOOK" then
        return scratch .. "/fixture-private unavailable executable"
    end
    return getenv(name)
end
submit(input, listener, "backend", scratch .. "/CBOM unavailable.json")
os.getenv = getenv
assert(message:find("Check the CBOM_LENS_CAPTURE_HOOK", 1, true))
assert_private(message)
assert_absent(scratch .. "/shell-marker")
