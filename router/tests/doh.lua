-- Run offline: lua5.1 tests/doh.lua ./bistu_auth_doh.lua
local helper = assert(loadfile(assert(arg[1], "pass the Lua helper path")))
local tests = 0
local function check(mode, host, input, expected)
    local output = {}
    local env = setmetatable({
        arg = {mode, host},
        io = {
            read = function(limit) return input and input:sub(1, limit) end,
            write = function(...) output[#output + 1] = table.concat({...}); return true end,
        },
        os = {exit = function(status) assert(status == 1); error("rejected") end},
    }, {__index = _G})
    local ok = pcall(setfenv(helper, env))
    assert(ok == (expected ~= nil) and table.concat(output) == (expected or ""),
        "unexpected result at fixture " .. (tests + 1))
    tests = tests + 1
end

local function hex(s)
    return (s:gsub("%s", ""):gsub("..", function(pair) return string.char(tonumber(pair, 16)) end))
end
local function word(n) return string.char(math.floor(n / 256), n % 256) end
local function rr(owner, kind, data)
    return owner .. word(kind) .. word(1) .. hex("0000003c") .. word(#data) .. data
end

-- Published RFC 8484 sections 4.1.1 and 4.2.2, request and AAAA response.
local qname = hex("03777777 076578616d706c65 03636f6d 00")
local question = qname .. hex("00010001")
local query = hex("000001000001000000000000") .. question
local rfc_aaaa = hex([[
    00008180000100010000000003777777 076578616d706c6503636f6d00001c00
    01c00c001c000100000e7d001020010d b8abcd00120001000200030004
]])
local host = "www.example.com"
check("encode", "WWW.Example.COM.", nil, query)
check("decode", host, rfc_aaaa, nil)
for _, invalid in ipairs({"", ".", "x..org", "-x.org", "x-.org", "1;exit", string.rep("a", 64)}) do
    check("encode", invalid, nil, nil)
end

local function response(records, extras)
    extras = extras or {}
    return hex("000081800001") .. word(#records) .. word(0) .. word(#extras)
        .. question .. table.concat(records) .. table.concat(extras)
end
local ptr = hex("c00c")
local v4 = hex("c0000201")
local direct = rr(ptr, 1, v4)
local canonical = "\5alias" .. hex("c010")
local alias = rr(ptr, 5, canonical)
local final = rr(canonical, 1, v4)
local other = rr("\6random" .. hex("c010"), 1, hex("01010101"))
local good = response({direct})
local answer = "192.0.2.1\n"
check("decode", host, good, answer)
check("decode", host, response({other, final, alias, rr(canonical, 1, hex("c0000202"))}),
    "192.0.2.1\n192.0.2.2\n")
-- Point to a previously compressed CNAME RDATA suffix.
local target_offset = 12 + #question + #ptr + 10
check("decode", host, response({alias, rr(word(49152 + target_offset), 1, v4)}), answer)
check("decode", host, response({other}, {direct}), nil)
check("decode", host, response({alias, rr(canonical, 5, ptr)}), nil)
check("decode", host, response({alias, final, direct}), nil)
check("decode", host, response({rr(ptr, 5, canonical .. "x"), final}), nil)
check("decode", host, response({rr(ptr, 5, hex("c0")), final}), nil)
check("decode", host, response({rr(ptr, 1, hex("c00002"))}), nil)
check("decode", host, response({rr(word(49152 + 12 + #question), 1, v4)}), nil)
check("decode", host, response({rr(hex("ffff"), 1, v4)}), nil)
check("decode", host, response({rr(hex("c001"), 1, v4)}), nil)
check("decode", host, response({rr("\11www.example\3com\0", 1, v4)}), nil)
check("decode", "other.example.com", good, nil)
for _, flags in ipairs({"00000180", "00018180", "00008380", "00008183", "00008980", "000081c0"}) do
    check("decode", host, hex(flags) .. good:sub(5), nil)
end
local opt = hex("00002904d0000000000000")
check("decode", host, response({direct}, {opt}), answer)
check("decode", host, response({direct}, {opt, opt}), nil)
check("decode", host, response({direct}, {hex("00002904d0010000000000")}), nil)
check("decode", host, good .. "x", nil)
check("decode", host, string.rep("x", 65536), nil)
for length = 0, #good - 1 do check("decode", host, good:sub(1, length), nil) end
print(tests .. " DoH wire fixtures passed")
