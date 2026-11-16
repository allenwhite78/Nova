-- A real interpreter running a real script, unmodified, on NOVA's Linux personality.
-- Compared line by line with the same binary on Linux.
print(_VERSION)
local function fib(n) if n < 2 then return n end return fib(n - 1) + fib(n - 2) end
print("fib(25) = " .. fib(25))
local t = {}
for i = 1, 20000 do t[i] = (i * 7919) % 10007 end
table.sort(t)
print("sorted: " .. t[1] .. " " .. t[10000] .. " " .. t[20000])
local words = {}
for w in ("the quick brown fox jumps over the lazy dog the end"):gmatch("%a+") do words[w] = (words[w] or 0) + 1 end
local keys = {}
for k in pairs(words) do keys[#keys + 1] = k end
table.sort(keys)
local parts = {}
for _, k in ipairs(keys) do parts[#parts + 1] = k .. "=" .. words[k] end
print("words: " .. table.concat(parts, ","))
print(string.format("floats: %.6f %.3e %g", math.pi, 6.02214076e23, 1 / 3))
local co = coroutine.wrap(function() for i = 1, 3 do coroutine.yield(i * i) end end)
print("coroutine: " .. co() .. " " .. co() .. " " .. co())
local ok, err = pcall(function() error("boom", 0) end)
print("pcall: " .. tostring(ok) .. " " .. err)
local f = assert(io.open("/cell/manifest.toml", "r"))
local n = 0
for _ in f:lines() do n = n + 1 end
f:close()
print("read its own manifest: " .. n .. " lines")
print("write a file: " .. tostring(io.open("/cell/out.txt", "w")))
local big = {}
for i = 1, 200000 do big[i] = tostring(i) end
print("200k strings, last = " .. big[#big] .. ", memory in use (KiB) > 1000: " .. tostring(collectgarbage("count") > 1000))
print("done")
