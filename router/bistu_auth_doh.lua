-- RFC 8484 application/dns-message bodies for the connectivity probe (Lua 5.1).
-- The caller verifies HTTPS, status and media type before passing a response.
local function host_name(host)
    host = host:gsub("%.$", ""):lower()
    assert(#host > 0 and #host <= 253)
    local labels = {}
    for label in (host .. "."):gmatch("([^.]*)%.") do
        assert(#label >= 1 and #label <= 63 and label:match("^[a-z0-9-]+$")
            and label:sub(1, 1) ~= "-" and label:sub(-1) ~= "-")
        labels[#labels + 1] = string.char(#label) .. label
    end
    return table.concat(labels) .. "\0"
end

local function uint16(body, pos)
    local hi, lo = body:byte(pos, pos + 1)
    assert(lo)
    return hi * 256 + lo
end

local function read_name(body, pos, limit)
    local labels, next_pos = {}, nil
    local length, jumps = 1, 0
    while pos < limit do
        local size = body:byte(pos)
        if size == 0 then
            -- Preserve label boundaries even when an on-wire label contains '.'.
            return table.concat(labels) .. "\0", next_pos or (pos + 1)
        elseif size <= 63 then
            length = length + size + 1
            assert(length <= 255 and pos + size < limit)
            labels[#labels + 1] = string.char(size) .. body:sub(pos + 1, pos + size):lower()
            pos = pos + size + 1
        else
            assert(size >= 192 and pos + 1 < limit)
            local target = (size - 192) * 256 + body:byte(pos + 1) + 1
            jumps = jumps + 1
            assert(target >= 13 and target < pos and jumps <= 128)
            next_pos = next_pos or (pos + 2)
            -- The complete suffix referenced by a pointer must precede it.
            limit, pos = pos, target
        end
    end
    error("incomplete DNS name")
end

local function decode(body, wanted)
    assert(body and #body >= 12 and #body <= 65535)
    local hi, lo = body:byte(3, 4)
    -- ID zero matches our query. Require a complete standard response, RCODE
    -- zero and the reserved Z bit clear. Other defined response flags may vary.
    assert(uint16(body, 1) == 0 and hi >= 128 and hi <= 135 and hi % 4 < 2
        and lo % 16 == 0 and math.floor(lo / 64) % 2 == 0 and uint16(body, 5) == 1)
    local answers, authorities, additions = uint16(body, 7), uint16(body, 9), uint16(body, 11)
    assert(answers > 0)
    local question, pos = read_name(body, 13, #body + 1)
    assert(question == wanted and uint16(body, pos) == 1 and uint16(body, pos + 2) == 1)
    pos = pos + 4
    local addresses, aliases, seen_opt = {}, {}, false
    for i = 1, answers + authorities + additions do
        local owner
        owner, pos = read_name(body, pos, #body + 1)
        local kind, class = uint16(body, pos), uint16(body, pos + 2)
        local data = pos + 10
        local stop = data + uint16(body, pos + 8)
        assert(stop <= #body + 1)
        if kind == 41 then
            -- OPT's extended RCODE and EDNS version must both be zero.
            assert(i > answers + authorities and not seen_opt and owner == "\0"
                and uint16(body, pos + 4) == 0)
            seen_opt = true
        elseif i <= answers and class == 1 then
            if kind == 1 then
                assert(stop == data + 4)
                local records = addresses[owner] or {}
                records[#records + 1] = table.concat({body:byte(data, stop - 1)}, ".")
                addresses[owner] = records
            elseif kind == 5 then
                local target, after = read_name(body, data, stop)
                assert(after == stop and (not aliases[owner] or aliases[owner] == target))
                aliases[owner] = target
            end
        end
        pos = stop
    end
    assert(pos == #body + 1)
    local visited = {}
    while aliases[wanted] do
        assert(not visited[wanted] and not addresses[wanted])
        visited[wanted] = true
        wanted = aliases[wanted]
    end
    return assert(addresses[wanted])
end

local function main()
    assert(#arg == 2)
    local wanted = host_name(arg[2])
    if arg[1] == "encode" then
        -- Zero ID, RD, one question, IN A.
        assert(io.write("\0\0\1\0\0\1\0\0\0\0\0\0", wanted, "\0\1\0\1"))
    elseif arg[1] == "decode" then
        local addresses = decode(io.read(65536), wanted)
        assert(io.write(table.concat(addresses, "\n"), "\n"))
    else
        error("expected encode or decode")
    end
end

if not pcall(main) then os.exit(1) end
