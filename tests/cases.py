"""Every capture, with the alerts it must cause. The harmless ones matter as much as the others."""
from __future__ import annotations

X = "X" * 16
SHELL = "() { :;}; echo; /bin/echo SHELLSHOCK_TEST"


def web(line, port=8080, **headers):
    head = "".join(f"{k.replace('_', '-')}: {v}\r\n" for k, v in {"Host": "lab.example", "User_Agent": "lab", **headers}.items())
    return {"port": port, "data": f"{line} HTTP/1.1\r\n{head}\r\n"}


# name: (what it is, how to build it, {rule id: number of alerts})
CASES = {
    "my_snort_test": ("The coursework capture, recorded with tcpdump", None, {1000000: 1}),
    "benign_test": ("An ordinary request from the coursework", None, {}),
    "shellshock_attempt": ("The Shellshock test request from the coursework", None, {1000001: 1}),
    # The coursework rule at its edges. "GET /" is 5 bytes, so 9 more put the pattern at byte 14.
    "pattern_at_14": ("The pattern exactly where the rule looks", web(f"GET /aaaaaaaa={X}"), {1000000: 1}),
    "pattern_at_13": ("The pattern one byte too early", web(f"GET /aaaaaaa={X}/"), {}),
    "pattern_at_15": ("The pattern one byte too late", web(f"GET /aaaaaaaaa={X}/"), {}),
    "pattern_15_long": ("One X missing", web(f"GET /aaaaaaaa={X[1:]}/"), {}),
    "pattern_other_port": ("The pattern on a port the rule does not cover", web(f"GET /aaaaaaaa={X}", 9090), {}),
    # Shellshock
    "shellshock_cookie": ("The same trick in a Cookie header", web("GET /", Cookie=SHELL), {1000001: 1}),
    "shellshock_spaces": ("Extra spaces inside the function", web("GET /", 80, Referer="()  {  :; };  /bin/id"), {}),
    "code_in_body": ("JavaScript in an uploaded text, not in a header", {"port": 8080, "data": "POST /notes HTTP/1.1\r\nHost: lab.example\r\nContent-Length: 38\r\n\r\nconst f = function() { return 1; }; //"}, {}),
    "code_in_query": ("A search for the words () { in a query", web("GET /search?q=()%20{%20}"), {}),
    # Path traversal
    "traversal": ("Three steps up from the web folder", web("GET /img/../../../etc/passwd"), {1000002: 1}),
    "traversal_encoded": ("The same with percent signs", web("GET /img/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd", 80), {1000002: 1}),
    "one_step_up": ("One step up, which normal pages use", web("GET /pages/../style.css"), {}),
    "dots_in_query": ("Dots in a search, not in the path", web("GET /search?q=wait.../../maybe"), {}),
    # Database injection
    "sql_union": ("Union select in a query", web("GET /item?id=1+UNION+SELECT+name,2+FROM+users"), {1000003: 1}),
    "sql_always_true": ("A condition that is always true", web("GET /item?id=5%20or%201=1"), {1000003: 1}),
    "word_union": ("A page about a credit union", web("GET /news?title=credit+union+selects+new+chair"), {}),
    "word_or": ("An ordinary search with or", web("GET /shop?q=red+or+2+blue=3"), {}),
    "path_union": ("A folder named union select", web("GET /union/select-committee"), {}),
    # Connections and pings
    "ssh_9": ("Nine connections in a minute", {"syn": 9, "port": 22}, {}),
    "ssh_12": ("Twelve connections in a minute", {"syn": 12, "port": 22}, {1000004: 3}),
    "ssh_slow": ("Twelve connections in twelve minutes", {"syn": 12, "port": 22, "gap": 60}, {}),
    "ping_normal": ("An ordinary ping", {"ping": 56}, {}),
    "ping_1000": ("Exactly 1,000 bytes", {"ping": 1000}, {}),
    "ping_1001": ("One byte over the limit", {"ping": 1001}, {1000005: 1}),
}
# A signature only finds what it describes. These show where these rules stop working.
KNOWN_MISSES = {
    "pattern_at_15": "The coursework rule is tied to one position. Moving the pattern by a single byte avoids it.",
    "shellshock_spaces": "The rule expects one space between () and {. Bash accepts more, so this request gets past it.",
}
