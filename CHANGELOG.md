2025-03-07:
* (0.75)

2025-03-05:
* First official release (0.75)

2025-03-21:
* Bump to v0.80 - Add support for external labels, such as BIOS calls. Improved code detection methods.

2025-06-13:
* Bump to v0.85 - Add the ability to define user-defined labels to the labels file. Increased error handling, more informational messages.

2025-06-18:
* Bump to v0.87 - Corrected issues with string detection where strings weren't being properly decoded.

2025-06-20:
* Bump to v0.89 - Bugfix for dropped `JP (IY)` instructions.
* Made JR decoding match the style of other jumps.
* Added template support for defining words
* Bump to v0.90 - Add support for defining words, corrected a but with byte processing.

2025-09-23:
* Bump to v0.91 - Bugfix for randomly switch to data.
* Code cleanup

2026-12-10:
* Retire `generate_string_locations.sh` and replace with `string_finder.py` for portability and better string finding
* Bump to v0.95.1 - Added the ability to add a comment to the disassembled code using template files.
