# Snort rule development

Development and tuning of intrusion detection rules, from an over-sensitive first version to precise signatures tested on malicious and legitimate traffic.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-snort-rules.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-snort-rules.html)

![Terminal listing test captures, each marked ok.](docs/snort-v2.webp)

*Harmless captures are tested too, such as a page about a credit union.*

## Problem statement

A detection rule that alerts on every packet has no value to an analyst. The objective was a rule that reports only the relevant traffic.

## Objectives

- Develop a rule that reports only relevant traffic.
- Measure the effect of each rule condition.
- Test on legitimate traffic as well as attacks.

## Key features

- Original coursework rule, preserved unchanged
- Five additional rules for Shellshock, path traversal, SQL injection, SSH connection flooding and oversized ICMP
- 27 captures with precisely defined expected alerts
- Cross-validation with Suricata
- Documented evasion cases

## Technical architecture

1. **Capture file.** Twelve packets recorded with tcpdump on a loopback interface.
2. **Protocol and port.** Keep only TCP traffic going to port 8080.
3. **Content.** Look for the 16 identical bytes of the test pattern.
4. **Position.** Offset 14 and depth 16 search only the bytes where the pattern can be.
5. **One alert.** Packet 4 is reported. The other eleven stay quiet.

**Built with:** Snort 2.9.20, Wireshark, tcpdump, Suricata, Python

## Installation and usage

Ubuntu with Snort 2.9 and Python 3. Suricata is optional.

```
# Test every rule with Snort
python3 tests/run.py

# Ask Suricata as well
python3 tests/run.py --engine suricata
```

`coursework/` holds the rules from the original exercise, unchanged.

## Results and testing

Reduced alerts from every packet to one precise detection, then extended the work to a rule set that performs as expected on 27 of 27 test captures. 27 captures.

### Initial rule and its limits

The first rule had only a header, so it matched every IP packet in the capture. That proves Snort is running, but an analyst could not use it: normal handshakes and responses raised the same alert as the traffic of interest.

### Tuning the signature

I opened the capture in Wireshark and found that only packet 4 carried the test pattern, 16 identical bytes in an HTTP request. The text before it is exactly 14 bytes long, so the pattern always starts at byte 14.

The final rule limits the protocol to TCP, the destination port to 8080, and the search to those 16 bytes.

### Optimising the inspection window

I tested depths of 15, 16 and 17. At 15, Snort refuses to load the rule because a 16-byte pattern cannot fit in a 15-byte window. At 16 and 17 it detects the packet.

### Outcome of the exercise

Specific protocol, port, content and position checks cut false positives sharply. The limit of this work is its scope: the pattern was a lab marker sent over a loopback interface, not live attack traffic.

### Extended rule set

The coursework rule was later extended into a tested rule set. An automated script generates captures at the boundary of each condition, runs Snort and compares the alerts with the expected results.

Testing revealed that the first SQL injection rule missed encoded spaces, which was corrected. Known evasion techniques are documented with the tests.

## Scope and limitations

- The captures are small and made for these rules. They are not traffic from a real network.
- A signature finds what it describes. Two known ways around the rules are listed with the tests.

## What I learned

- A useful alert is a specific one. Protocol, port, content and position each removed false alarms.
- A rule can fail before it ever runs. Snort refused to load a depth of 15 for a 16-byte pattern.

## Origin

Completed coursework for Intrusion Analysis and Incident Management, Al Ain University, later extended. All names, addresses and data in the examples are fictional.
