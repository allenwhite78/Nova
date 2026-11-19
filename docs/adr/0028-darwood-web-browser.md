# ADR-0028: Darwood, a light web browser built into NOVA

**Status:** accepted and built.

## Context
The owner asked for "a really lightweight web browser, built into NOVA, called Darwood, with all the capabilities it would need". A browser reads the most hostile input there is: pages written by anyone, served by anyone, sent over a network anyone can touch. NOVA already had the parts:
- a network service (ADR-0022, ADR-0026);
- Linux programs with OpenSSL (ADR-0021);
- a sandboxed file viewer for pictures (`fview`);
- a desktop whose apps describe themselves in text.

The question was how to put them together without the kernel ever reading web content.

## Decision

### Three parts, two sandboxes
1. **`darwood-net`, the fetcher.** An ordinary Linux program (`linux-apps/darwoodnet.c`, glibc, the runtime cell's OpenSSL 3). It makes one HTTP or HTTPS request per run:
   - TLS 1.2 or later;
   - the certificate is checked against the public roots in the runtime cell (`/etc/ssl/certs`), and the host name too.

   It writes the raw response to its standard output and never parses it. It has no capabilities and no fixed hosts: its manifest says `net = "web"`.
2. **`darwood-engine`, the reader.** A `no_std` NOVA program with one capability, `emit`. It reads the raw response:
   - status, headers, chunked transfer coding, gzip/deflate (reusing `fview`'s bounded inflater);
   - the character set (UTF-8, Windows-1252/Latin-1);
   - HTML, with a bounded tokenizer and a streaming builder: a stack of open elements, never a document tree;
   - a CSS subset: `display:none` and `visibility:hidden` in `style` attributes and in `<style>` rules with one simple selector.

   It hands back a small line format: blocks, text runs with bold/italic/code flags and link ids, links, pictures, forms, fields and options. It resolves every address against the page's and drops any scheme but `http` and `https` (`javascript:`, `data:`, `file:` …).
3. **`kernel/src/ui/darwood.rs`, the window.** NOVA's own: the address bar, the buttons, layout, fonts and drawing. It reads only the engine's line format, and that too as hostile input (`web::parse`: every count bounded, every link id checked, every address re-parsed). Pictures are fetched like pages, unwrapped by the engine (`body` mode) and decoded by `fview`.

`kernel/src/weburl.rs` (address parsing and resolution) is one file, built into the kernel, the engine cell and the host checker.

### What the fetcher may reach: decided by NOVA, per fetch
- **One host and port per run.** `net = "web"` gives a cell no hosts. When Darwood fetches, the kernel grants that run exactly the URL's host and port (`task::spawn_session(…, web)`). The Linux personality's allow-list enforces it as for any other cell. Only a cell whose signed manifest says `net = "web"` can be given such a grant.
- **Public addresses only**, unless the owner asked for a local one. The network service (`netdrv`) checks the address a name resolves to: private, loopback, link-local, shared (100.64/10), multicast and reserved ranges are refused (open flag `ARG0 bit 0`, counted in the mailbox). This stops a web page from making NOVA reach the owner's router, printer or another computer (CSRF against the local network, DNS rebinding):
  - **Typed or bookmarked:** private only if the owner typed a private address (`192.168.1.1`, `printer.local`). A *name* that resolves to a private address is refused.
  - **Links, pictures, forms and redirects from a public page:** public only. A blocked page offers **Open anyway**, which the owner must press.
  - **From a local page** (one the owner opened): local addresses are allowed, so a router's own pages work.
- **One fetch at a time**, as a **session**: the Linux program runs in 20 ms turns (as terminal programs do, ADR-0024) and parks while it waits for the network, so the desktop never freezes. A session has no terminal: the kernel writes its standard input, and its raw standard output (up to 8 MB) is the result.
- **Limits:**
  - 30 s per fetch inside the fetcher and 45 s in the kernel;
  - 6 MB per response;
  - 8 redirects;
  - 24 pictures per page, at most 1 MB each after decoding the transfer.

### What Darwood does
- Address bar (typed names get `https://`), Back, Forward, Reload/Stop, Home, bookmarks (☆, Ctrl+D).
- A start page with bookmarks, recent pages and how Darwood keeps the owner safe.
- Links, with keyboard focus (Tab, Enter).
- Headings, paragraphs, lists (numbered too), quotes, preformatted text, tables (as rows), rules and pictures.
- Forms: text, password, checkbox, radio, list, text area, hidden fields; sent with GET or POST (URL-encoded).
- Redirects; status pages (404 …); plain text; pictures on their own.
- Scrolling (keys, scroll bar).
- Bookmarks and history are kept on the NOVA store under the system's own namespace `nova:darwood`.
- The intent bar opens an address in Darwood (`example.com`, `https://…`).
- Agents: `browse <window> <address>`; `windows` describes the page as text, with link, field and picture numbers, which `press` uses.

### Deliberately not done
- **No JavaScript.** `<noscript>` is shown, as in a browser with scripting off. Running a page's programs is the largest attack surface a browser has. NOVA's WebAssembly runtime could host a JavaScript engine later, inside a cell. That needs its own ADR.
- **No cookies and no storage for sites.** Nothing a site sends is kept, so a site can't follow the owner, and sign-ins don't work.
- **No downloads** yet: files are described, not saved.

## Tested (`_darwood` in `tools/nova.py`)
**On the host:**
- The engine gives exactly the stored pages for `tests/web/*.html`.
- Their words are exactly those Python's own HTML parser finds (`tools/webref.py`). Also checked by hand on a 3,000-word real page.
- Fuzzing (`webcheck --fuzz`) gives 0 panics.

**On NOVA, against a host server over HTTP and HTTPS (test CA):**
- Page content:
  - the page, its picture (decoded, 96×96);
  - no script ran; `<noscript>` shown; CSS-hidden text hidden;
  - no cookies sent.
- Navigation:
  - links, Back, redirects, a redirect loop stopped;
  - chunked and gzip responses; plain text; a 404 page;
  - a page over 6 MB refused.
- Forms with GET (text, checkbox, list, hidden) and with POST.
- Bookmarks and history survive a restart.
- The intent bar opens an address.

**The fetcher's limits:**
- A private address is refused when only public ones are allowed, and counted by the network service.
- A fetcher granted one port can't reach another.
- The release fetcher refuses the test CA's certificate; the test fetcher accepts it.
- A cell without `net = "web"` can't be given a grant.

**Attacks, simulated by declaring the test host "public" (`opt/nova/darwood` = `public=10.0.2.2`):**
- A public page's picture on a private address is blocked, and the server never sees the request.
- A link from a public page to a private address is blocked, with the owner's override.
- A redirect from a public page to a private address is blocked.

**Negative controls:**
- With the public-only check off, the same picture is fetched from the private server.
- With the allow-list off, the fetcher reaches the port it wasn't granted.

## Not yet
- JavaScript, cookies, downloads, `<video>`/`<audio>`, frames (shown as links), most of CSS (no colours, columns, fonts or positioning). Pages are shown in NOVA's own reading layout.
- Pictures inside a line of text are shown on lines of their own. SVG pictures are not shown.
- One fetch at a time; no HTTP/2, no keep-alive, no cache.
- IPv4 only. Names are checked for privacy only after they resolve (by `netdrv`). Typed `.local` and `localhost` names are treated as local.
- Text in scripts the fonts lack (CJK, emoji) shows as boxes.
