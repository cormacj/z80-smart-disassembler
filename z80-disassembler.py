#!/usr/bin/env python3
"""
Copyright (C) 2025-2026 Cormac McGaughey

This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; version 2.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program; if not, write to the Free Software Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
"""

#BUG: LD A,(0x0009) isn't parsing out the hex part for labels
#BUG: disassemling still produces references to instructions that aren't there.
#BUG: -c 0 produces DEFB 0x1 0x1 rather than DEFB 0x1

"""
See README.md for full details.

This program is designed to try and disassemble Z80 code and return something as close to the original
as possible. This means that strings and data need to be identified, and all the code needs to processed
and decoded.

The difficulties with this are as follows:
1. In the Amstrad CPC you can't always just go "Ok, heres the entry point, follow the code" because RSXs and
   ROMs use a selection of jumps identified by the RSX commands. This is also complicated by the Z80 command "JP (IX)"
2. Some strings look like code, and some code looks like string. This means that sometimes short strings will be missed,
   and sometimes a string gets decoded with a jump to something thats not actually a routine.
"""


# what do I need?
# array for code store
# - binary array, store at code location to simplify things
#
# array for identifying what each byte probably is
# array for labels/merged with template/needs to support EQUs for external calls eg &BB19
# array for strings with locations

import csv
import sys
import re
import os
from collections import defaultdict
from collections import UserDict
from dataclasses import dataclass

from z80comments import explain
from z80dis import z80

# --- Globals -----

# Used for processing the template file.
@dataclass
class Pointer:
    ispointer: bool = False
    source: int = 0
    destination: int = 0

# Variables as needed
list_address = 1
min_length = 3
printed_labels = defaultdict(list)
extern_labels = defaultdict(list)
labels = defaultdict(set)
template_labels = defaultdict(set)
comment_labels = defaultdict(set)
terminator_list=[0,13,0x8d] # Null, CR and CR+0x80, Ascii + 0x80 is assumed
commentlevel=2
explainlevel=0
code=defaultdict(UserDict)
"""
code array structure is:
code[address][0] = [bin_code]
code[address][1] = [code type]
    code type is one of:
    C = Code
    B, W =  Byte or word
    S = String
code[address][2] = [label pass 1]
code[address][3] = [label pass 2]
"""

# Variables for stats
stats_labels=0 # Number of labels generated
stats_d_labels =0 # data labels
stats_c_labels =0 # code labels
stats_loc=0 # Lines of code generated
# stay_in_code = True # Don't process strings, unless its after a RET, JP, or data label
strings_with_locations = []
str_locations = {}
str_sizes = {}
hexstyle = "0x"
asm_type_id = 0
code_min = 0
myversion = "0.95.1"


#--- Debugging functions ---

def dump_code_array(label="",address=""):
    """
    A debug procedure to print out the data structure.

    @params:
        label   - Optional: Print something informational
        address - Optional: Just print a single code[] entry for that address. If address is omitted, the whole array will be printed.
    """
    if address!="":
        loop=to_number(address)
        if is_alphanumeric(code[loop][0]):
            ala=chr(code[loop][0])
        else:
            ala=""
        print(f'{label} {hex(loop)}: {code[loop][0]:02x} {code[loop][1]} {code[loop][2]} {code[loop][3]} "{ala}"')
    else:
        for loop in range(min(code),max(code)):
            if is_alphanumeric(code[loop][0]):
                ala=chr(code[loop][0])
            else:
                ala=""

            print(f'{label} {hex(loop)}: {code[loop][0]:02x} {code[loop][1]} {code[loop][2]} {code[loop][3]} "{ala}"')

def is_alphanumeric(byte):
    return (31 <= byte <= 126)  #or (65 <= byte <= 90) or (97 <= byte <= 122)

def is_terminator(byte):
    if byte in terminator_list:
        return True
    elif ((31 + 128) <= byte <= (126 + 128)): #Anything printable+0x80
        return True
    else:
        return False

def decode_terminator(byte):
    if byte>0x9f: #Asc 31+0x80
        return f"\", '{chr(byte-0x80)}' + {hexstyle}80"
    else:
        return f"\", {hexstyle}{byte:02x}"

def debug(message,arg1="",arg2="",arg3=""):
    """
    Just print a message if debug is enabled.
    """
    if args.debug:
        print("*debug* ",message,arg1,arg2,arg3)
#--------------------------------

def asmtype():
    """
    Produce a shorthand version of assembler type so I don't constantly have to do if args.assembler=="maxam"
    1=z88
    2=z80asm
    3=maxam
    4=pyradev
    """
    match args.assembler:
        case "z88":
            return 1
        case "z80asm":
            return 2
        case "maxam":
            return 3
        case "pyradev":
            return 4
        case _:
            print("Invalid assembler type in asmtype()")
            sys.exit(1)


def get_hex_prefix():
    """Return the hex prefix string for the current assembler type."""
    match asm_type_id:
        case 3:
            return "&"
        case 4:
            return "#"
        case _:
            return "0x"


def inc_program_counter(pc,inc):
    """
    It's a 16 bit system. You can't go past 0xffff
    """
    return (pc + inc) & 0xffff

def process_hextype(hexaddr):
    return hexaddr.replace("0x", hexstyle)


def build_strings_from_binary_data(binary_data, min_length=3):
    """
    Searches binary data for ASCII strings of at least min_length and returns a list of found strings.

    Args:
        binary_data (bytes): The binary data to search.
        min_length (int): The minimum length of ASCII string to find. Default is 4.

    Returns:
        list[str]: List of ASCII strings found in the binary data.
    """
    # Regular expression to match runs of printable ASCII characters
    pattern = rb'[\x20-\x7E]{%d,}' % min_length
    matches = re.findall(pattern, binary_data)

    # Decode bytes to string, ignoring errors
    return [m.decode('ascii', errors='ignore') for m in matches]

def print_progress_bar(iteration, total, prefix='', suffix='', decimals=1, length=50, fill='█', print_end="\r"):
    """
    Call in a loop to create terminal progress bar.
    If code output isn't going to a file, don't use progress bars.
    @params:
        iteration   - Required  : current iteration (Int)
        total       - Required  : total iterations (Int)
        prefix      - Optional  : prefix string (Str)
        suffix      - Optional  : suffix string (Str)
        decimals    - Optional  : positive number of decimals in percent complete (Int)
        length      - Optional  : character length of bar (Int)
        fill        - Optional  : bar fill character (Str)
        print_end   - Optional  : end character (e.g. "\r", "\r\n") (Str)
    """
    if (args.outfile is not None) and (not args.debug) and (not args.quiet):
        percent = ("{0:." + str(decimals) + "f}").format(100 * (iteration / float(total)))
        filled_length = int(length * iteration // total)
        bar = fill * filled_length + '-' * (length - filled_length)
        print(f'\r{prefix} |{bar}| {percent}% {suffix}', end=print_end)


def do_write(asm_string=""):
    """
    Write generated code to either a file or a screen.
    """
    global stats_loc
    stats_loc=stats_loc+1
    if args.outfile is not None:
        asm_string=asm_string+'\n'
        asm_file.write(asm_string)
    else:
        print(asm_string)

def get_from_code(addr,idx):
    """
    A simple function to return only data if its inside the code we're working on.
    """
    if is_in_code(addr):
        return code[addr][idx]
    else:
        return ""

def display_version_info():
    """
    Display a version string.
    Note: This also means that I could allow custom headers later.
    """
    print()
    print(f'{os.path.basename(sys.argv[0])} - v{myversion} - A Smart Z80 reverse assembler')
    print('Visit https://github.com/cormacj/z80-smart-disassembler for updates and to report issues' )
    print()

def output_version_info():
    """
    Put the version string to the file.
    Note: This also means that I could allow custom headers later.
    """
    tmp=""
    for userargs in sys.argv:
        # print(f'l={l} argv={sys.argv[0]}')
        if userargs==sys.argv[0]:
            tmp=tmp+os.path.basename(sys.argv[0])+" "
        else:
            tmp=tmp+userargs+" "

    do_write(";-----------------------------------")
    do_write(f'; Produced using: {os.path.basename(sys.argv[0])} v{myversion} - A Smart Z80 reverse assembler')
    do_write('; Visit https://github.com/cormacj/z80-smart-disassembler for updates and to report issues' )
    do_write(f';\n; Command line used: {tmp}')
    do_write(";-----------------------------------\n")

def check_for_pointer(addr):
    """
    Input:
    Example: addr = 0xc000
    Returns: Pointer.ispointer=False, pointer.source=0xc000, pointer.destination=0xc0000

    Example: (0xc000) (in the binary it points to 0xd123)
    Returns: Pointer.ispointer=True, pointer.source=0xc000, pointer.destination=0xd123

    @params:
        addr    - Required: Address in the binary data array for a pointer address
    """

    if addr[0]=="(":
        # Yup, we have a pointer
        p_addr=to_number(addr.replace("(","").replace(")",""))-code_org
        destination=(bin_data[p_addr+1]*0x100)+(bin_data[p_addr]) #Get the address where the pointer is pointing to
        # print("check for ptr:",hex(p_addr),hex(destination))
        return Pointer(ispointer=True, source=to_number(p_addr), destination=destination)
    else:
        # Not a pointer, just a number
        val=to_number(addr)
        return Pointer(ispointer=False, source=val, destination=val)

def load_labels(filename):
    ln=0
    try:
        with open(filename, mode ='r') as file:
            for lines in file:
                ln=ln+1
                #Lots, and lots of error checking
                if lines.lower()[0]!=";" and lines!="":
                    # Process added comments
                    if lines.find(';')>1:
                        # If theres an extra comment, grab that then parse out the label
                        added_comment=lines.split(';')[1].strip()
                        parsed=lines.split(';')[0].split()
                    else:
                        # No comment? Just parse the label.
                        parsed=lines.split()
                        added_comment=""
                    if len(parsed)<3 and len(lines)>1:
                        print(f'\nInvalid line in {filename} at line {ln}: {lines}')
                    if len(parsed)==3:
                        lname=parsed[0]
                        addr=to_number(parsed[2])
                        # print(lname,hex(addr))
                        # print("code=",hex(min(code)),hex(max(code)))
                        if lname[0]!=";" and is_in_code(addr):
                            # print("in code",hex(addr))
                            # update_label_name(addr,"C")
                            code[addr][2]=lname
                            code[addr][3]=lname #Overwrite string defs
                            template_labels[addr]=lname #and template label
                            # print("Lookup:",lookup_label(addr))
                        elif lname[0]!=";":
                            extern_labels[addr].append(lname)
                            extern_labels[addr].append(0)
                            extern_labels[addr].append(added_comment)
                            # print(hex(addr),is_in_code(addr))
    except OSError:
        print("Error: Could not open labels file:", filename)
        sys.exit(1)


def process_template(filename):
    """
    Read the template file, and decode what is being requested.

    Example template will look like this:
    ;roms are org 0x0c000
    ;start address, data type, label
    ;data types:
    ; b = byte
    ; w = word
    ; s = string
    ; c = code
    ; p = pointer
    0xc000,0xc000,b,ROM_TYPE
    0xc001,0xc001,b,ROM_MAJOR
    0xc002,0xc002,b,ROM_MARK
    0xc003,0xc003,b,ROM_MOD
    0xc004,0xc004,p,CMD_TABLE_PTR
    0xc006,(0xc004),c,ROM_INIT

    Comments are lines that start with ";"
    """

    begin=0
    end=0

    try:
        with open(filename, mode ='r') as file:
            ln=0
            csvFile = csv.reader(file)
            for lines in csvFile:
                ln=ln+1
                try:
                    if (lines!=[]):
                        if (lines[0][0]!=";"): #If not a comment or blank
                            # print(lines)
                            start_template=check_for_pointer(lines[0])
                            if start_template.ispointer:
                                begin=start_template.destination
                            else:
                                begin=start_template.source

                            end_template=check_for_pointer(lines[1])

                            # Next check for pointers and assign addresses as needed.
                            if end_template.ispointer:
                                end=end_template.destination
                            else:
                                end=end_template.source

                            datatype=lines[2]
                            label=lines[3]

                            # Handle a comment to be added to the .asm file
                            comment=""
                            if (len(lines)==5):
                                comment=lines[4]
                                comment_labels[begin]=comment

                            debug(f'Tagging {label}: {hex(begin)}')
                            if not (code_org <= begin < (len(bin_data)+code_org)):
                                print("\nError: Out of bounds address in template:")
                                print(f"\t{lines[0]},{lines[1]},{lines[2]},{lines[3]}")
                                sys.exit(1)

                            code[begin][2]=label
                            code[begin][3]=label
                            template_labels[begin]=label
                            addr=begin
                            match datatype.lower():
                                case "b":
                                    mark_handled(addr,1,"Db")
                                case "w":
                                    mark_handled(addr,1,"Dw")
                                case "c":
                                    for loop in range(begin,end):
                                        mark_handled(loop,1,"C")
                                    mark_handled(addr,3,"C")
                                case "p":
                                    mark_handled(addr,2,"Dp")
                                case "s":
                                    for loop in range(begin,end-1):
                                        mark_handled(loop,1,"S")
                                case _:
                                    print("Unknown data type: ",datatype.lower())
                                    sys.exit(1)
                except Exception as e:
                    print(f"\n\nError processing template file at line {ln}: {lines[0] if lines else '<empty>'}: {e}")
                    sys.exit(1)
    except OSError:
        print("Error: Could not open template file:", filename)
        sys.exit(1)

def to_number(n):
    """
    Convert a string in most formats to a number
    @params:
        n   - Required: A string containing a number in any format
    """
    try:
        return int(str(n), 0)
    except (ValueError, TypeError):
        try:
            return int('0x' + str(n), 0)
        except (ValueError, TypeError):
            try:
                return float(n)
            except (ValueError, TypeError):
                print(f"\n\nError occurred. Invalid number: {n}")
                sys.exit(1)

def parse_arguments():
    """

    Process all the command line parameters
    returns ArgumentParser in args
    """
    import argparse

    parser = argparse.ArgumentParser(description="A Smart Z80 reverse assembler",
    epilog="This program comes with ABSOLUTELY NO WARRANTY. \
You may distribute copies of the program under the terms \
of the GNU General Public License as published by \
the Free Software Foundation; either version 2 of the \
License, or (at your option) any later version.\
\
The complete text of the GPL can be found in \
/usr/share/common-licenses/GPL."
)

    required = parser.add_argument_group("Required arguments")
    recommended = parser.add_argument_group("Recommended arguments, but optional")
    style = parser.add_argument_group("Formatting options")

    required.add_argument(dest="filename", metavar="filename", action="store",help="A Z80 binary file.")
    # parser.add_argument('-p', '--pat', metavar ='pattern',
    #                     required = True, dest ='patterns',
    #                     action ='append',
    #                     help ='text pattern to search for')


    # parser.add_argument("-v", dest="verbose", action="store_true", help="verbose mode")
    parser.add_argument("-q", dest="quiet", action="store_true", help="Quiet mode - don't display progress bars.")
    recommended.add_argument("-o", dest="outfile", action="store", help="Output file. If omitted, then disassembly will go to the screen.")

    style.add_argument(
        "-t",
        dest="templatefile",
        action="store",
        help="Use a template file. This helps decode strings and allows for fine tuning disassembly. See README.md for more details")

    style.add_argument(
        "--labels",
        dest="labelsfile",
        action="store",
        help="Use a label file. This file provides user-defined labels that may be external to the program. See README.md for more details")

    style.add_argument(
        "-s", dest="stringterminator",
        action="append",
        help=f"string terminator value - defaults are {terminator_list} and printable characters+0x80. You can supply a number, or a single character. You can repeat this as many times as needed.")

    style.add_argument(
        "-a","--assembler",
        action="store",
        dest="assembler",
        choices={"z88","z80asm", "maxam","pyradev"},
        default="z88",
        help="Format the code for particular assemblers. The default is z88.",
    )
    style.add_argument(
        "--style",
        dest="style",
        action="store",
        choices={"asm", "lst"},
        default="asm",
        help="asm produces a file that can be assembled. lst is a dump style output. The default is asm style.",
    )

    recommended.add_argument(
        "-l","--load",
        dest="loadaddress",
        action="store",
        default="0x100",
        help="Specify where in RAM the code loads",
    )

    recommended.add_argument(
        "-e","--end",
        dest="endaddress",
        action="store",
        default="0",
        help="Specify an address to stop disassembling. See README.md for more details.",
    )

    style.add_argument(
        "--xref",
        dest="xref",
        action="store",
        choices={"off", "on"},
        default="on",
        help="Enable or disable cross references for labels",
    )
    style.add_argument(
        "--stayincode",
        dest="stay_in_code",
        action="store_true",
        # choices={"1", "2"},
        default=False,
        help="Don't try to decode data after a RET/JP",
    )
    style.add_argument(
        "--labeltype",
        dest="labeltype",
        action="store",
        choices={"1", "2"},
        default="1",
        help="1: Uses short label names eg D_A123 or C_A345  2: Uses descriptive label names, eg data_A123 or code_A123",
    )

    style.add_argument(
        "-c","--comments",
        dest="commentlevel",
        action="store",
        choices={"0","1", "2"},
        default="2",
        help="0: No comments 1: Address  2: (Default) Address+hex and ascii dump",
    )
    style.add_argument(
        "--explain",
        dest="explainlevel",
        action="store",
        choices={"0","1", "2"},
        default="0",
        help="0: (Default) No code explanations 1: Data references only  2: Everything",
    )
    parser.add_argument("-d", "--debug", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    return args  # paramaterize everything


def validate_arguments(argslist):
    """
    Process any command line parameters that don't need to moved out to the main area of code
    """

    global asm_file
    global stay_in_code
    global hexstyle
    global commentlevel
    global explainlevel
    global asm_type_id

    asm_type_id = asmtype()

    # print(argslist)
    # Ensure that supplied arguments are valid
    hexstyle = get_hex_prefix()

    if argslist.debug:  # pragma: no cover
        print("--- debug output ---")
        print(f"  {argslist=}")
        print("")
    if argslist.outfile is not None:
        print("Writing code to ",argslist.outfile)
        print()
        try:
            asm_file=open(argslist.outfile, 'w')
        except OSError:
            print("Error: Could not write to output file:", argslist.outfile)
            sys.exit(1)

    if argslist.stringterminator is not None:
        for terms in argslist.stringterminator:
            # If it's not a hex number or an actual number, then get the ascii of
            if (not terms.isdigit()) and terms[0:2]!="0x":
                if len(terms)>1:
                    print("Error: Terminators can only be a single character, or a number, eg -s X -s 81 -s 0xff")
                    sys.exit(1)
                terms=ord(terms)
            terminator_list.append(to_number(terms))
    commentlevel=to_number(argslist.commentlevel)
    explainlevel=to_number(argslist.explainlevel)
    stay_in_code=argslist.stay_in_code

    if argslist.assembler=="z80asm":
        argslist.labeltype=2

    #Now ensure that the template file can be opened
    try:
        if argslist.templatefile:
            f=open(argslist.templatefile,'r')
            f.close()
    except OSError:
        print("Error: Could not open template file:", argslist.templatefile)
        sys.exit(1)
    #And ensure that the output file can be written
    try:
        if argslist.outfile:
            f=open(argslist.outfile,'w')
            f.write("\n")
            f.close()
    except OSError:
        print("Error: Could not write to output file:", argslist.outfile)
        sys.exit(1)




def code_output(address, code, display_address, comment="", added_details="",nocomment=False):
    """
    Output a formatted line of code.
    Provides the ability to fine tune what is output (later coding)
    @params:
        address         - Required: Current program counter location
        code            - Required: Decoded opcodes
        display_address - Required: A toggle to handle if address is printed or not
        comments        - Optional: Used for additional information. Currently used for opcode explanations.
        added_details   - Optional: Currently used for text+hex dump
        nocomment       - Optional: Override commentlevel settings
    """
    # print_label(address)
    if asm_type_id in (3,4):
        colon=""
    else:
        colon=":"
    addr = f"{hexstyle}{address:x}{colon} " if display_address else ""
    if nocomment:
        output=f"    {code}"
    else:
        match commentlevel:
            case 0:
                output=f"    {code}"
            case 1:
                output=f"    {code:32}  ;{addr}"
            case 2:
                output=f"    {code:32}  ;{addr} {added_details}"

    if args.style == "asm":
        do_write(f"{output} {comment}")
    else:
        do_write(f"{addr} {added_details:20}    {code:25}  ; {comment}")


def add_extra_info(opcode, newline="X"):
    """
    Takes an opcode and returns a hex+text dump of the binary data for that.
    @params:
        opcode  - Required: A small binary data array
        newline - Optional: Print a newline, if needed.
    """
    d = z80.decode(opcode, 0)
    data_dump = ""
    txt_dump = ""
    for loop in range(0, d.len):
        data_dump = data_dump + f"{opcode[loop]:02x} "
        if opcode[loop] > 31 and opcode[loop] < 127:
            txt_dump = txt_dump + chr(opcode[loop])
        else:
            txt_dump = txt_dump + "."
    if newline == "":
        return f'\n{" ":31};{" ":8} {data_dump} "{txt_dump}"'
    else:
        return f' {data_dump} "{txt_dump}"'

def is_in_code(addr):
    """
    Check to see if an address falls inside the code location
    @params:
        addr    - Required: address to be checked.
    Returns a boolean True if the address is inside the code, otherwise False.
    """
    if (addr>=code_min) and (addr<=(end_of_code)):
        return True
    else:
        return False

def mark_handled(start_address, size, data_type):
    """
    Marks the code array to classify what the area is going to be
    @params:
        start_address   - Required: The start address of the area to be marked off.
        size            - Required: Number of bytes to mark
        data_type       - Required: What kind of data is this, eg C or D etc
    """
    # Mark an identified address (or range of addresses) with a data type if it's inside the code
    if is_in_code(start_address):
        update_label_name(start_address,data_type)
        for addr in range(start_address, start_address + size + 1):
            code[addr][1]=data_type


def identified(address):
    """
    Shorthand for code[address][1]
    """
    if(address in code):
        return code[address][1]
    else:
        return ""

def type_lookup(datatype):
    match datatype:
        case "S":
            return "string"
        case "D":
            return "data"
        case "Db":
            return "data"
        case "Dw":
            return "data"
        case "Dp":
            return "data"
        case "C":
            return "code"


def update_label_name(addr, data_type):
    """
    Create a label name if the address is inside the code
    @params:
        addr      - Required: Address
        data_type - Required: data type C/D
    Returns:
        A string in the format D_1234 or data_1234 is returns
    """

    #Flag a traceable default if something strange happens
    result="error"

    match to_number(args.labeltype):
        case 1:
            result = data_type
        case 2:
            result = type_lookup(data_type)
        case _:
            result = data_type

    if is_in_code(addr):
        code[addr][2]=f'{result}_{addr:04X}'

def update_xref(addr, xref):
    """
    Add to the xref table. Best to explain this is with an example:
        0xA123: JP 0xB456
    In this example, this function adds 0xA123 to the coress reference address array at 0xB456, and would be used as update_xref(0xB445,0xA123)
    @params:
        addr    - Required: address that will be
        xref    - Required: tracked address from cross reference
    """
    labels[addr].add(xref)

def lookup_label(addr, prettyprint=""):
    """
    Return a hex address if addr is outside the code
    If it's inside the code, then generate the label based on what args.labeltype is
    (Currently 1 = C_89AB and 2 = code_89AB)

    @params:
        addr        - Required: address of label to be looked up
        prettyprint - Optional: add padding to the label

    Returns:
        Formatted String
    """
    global extern_labels
    if not is_in_code(addr):
        debug("-->Not in code")
        if addr in extern_labels:
            extern_labels[addr][1]+=1
            return extern_labels[addr][0]
        else:
            return f'{hexstyle}{addr:x}'
    elif prettyprint != "":
        if (code[addr][2]!="") and (is_in_code(addr)):
            if asm_type_id>1:
                tmp=f'{code[addr][2]}'
                return tmp
            else:
                return f'{code[addr][2]}'
        else:
            return f'{hexstyle}{addr:x}'
    else:
        debug("---> hit lookup_label end")
        return (
            # f"{result}_{addr:X}"
            f'{code[addr][2]}{" ":9}'
            if (code[addr][2]!="")
            and (is_in_code(addr))
            else f'{hexstyle}{addr:x}'
        )


def handle_data(b):
    """
    Due to how the z80 disassembly library decodes instructions, this function returns the address used in a LD instruction
    The library returns the address  in one of several areas.

    @params:
        b   - a decoded instruction

    Returns:
        address, if it was discovered or None if it was something like "LD (HL),A"

    """

    if b.operands[0][0] is b.operands[0][0].ADDR_DEREF:  # if not a LD (HL)
        return b.operands[0][1]
    elif b.operands[1][0] is b.operands[1][0].ADDR_DEREF:  # is a LD (0x1234),HL
        return b.operands[1][1]
    elif b.operands[1][0] is b.operands[0][0].ADDR_DEREF:  # is a LD HL,(0x1234)
        return b.operands[1][1]
    elif b.operands[1][0] is b.operands[1][0].IMM:  # is a LD (0x1234),HL
        return b.operands[1][1]
    if (b.operands[0][0] is b.operands[0][0].REG) or (
        b.operands[1][0] is b.operands[0][0].REG
    ):
        return None  # b.operands[1][1]
    else:
        return b.operands[1][1]


def handle_jump(b, current_address,only_relative=False):
    """
    Figure out the actual address of a relative jump, or just return the address.
    The disassembler library decodes a relative jump wierdly:
      >>> b=z80.disasm(b'\x18\xE7\x00', 0)
      >>> print(b)
      JR 0xffe9
      >>> print(b)
      OP.JR
      .operands[0] = (<OPER_TYPE.ADDR: 3>, -23)
      >>> b=z80.disasm(b'\x18\x07\x00', 0)
      >>> print(b)
      JR 0x0009
    So for relative addresses, do the math to get the actual address so we can make it a label

    If its not relative and not JP (HL), return the address

    @params:
        b               - A decoded instruction
        current_address - the program counter address

    Returns:
        A hex address with relative addresses adjusted based on current_address
    """

    if b.op.name in ("JR", "DJNZ"):  # relative
        relative_correction = 0
        if b.operands[0][0] is b.operands[0][0].ADDR:
            relative_correction = to_number(b.operands[0][1])
        elif b.operands[1][0] is b.operands[1][0].ADDR:
            relative_correction = to_number(b.operands[1][1])
        if only_relative:
            return relative_correction
        else:
            return current_address+relative_correction
    elif ("(" not in z80.disasm(b)) and b.operands[0][0] is not b.operands[0][0].REG_DEREF:  # if not a JP (HL)
        if b.operands[0][0] is b.operands[0][0].ADDR:
            # print(hex(b.operands[0][1]))
            return to_number(b.operands[0][1])
        elif b.operands[1][0] is b.operands[1][0].ADDR:
            # print(hex(b.operands[1][1]))
            return to_number(b.operands[1][1])
    return None

def print_label(addr):
    debug(f"print_label({addr})")
    global stats_c_labels
    global stats_d_labels
    if (addr in labels) or (addr in template_labels):
        if lookup_label(addr,1)[0]!="0": # Edge case fix. Sometimes I was getting hex codes as a label
            if (code[addr][2]!=""):
                labelname=code[addr][2]+":"
                debug("0: code array",labelname)
            elif (addr in template_labels):
                labelname=template_labels[addr]+":"
                debug("1:",labelname)
            else:
                labelname=lookup_label(addr,1)+":"
                debug("2:",labelname)

            if code[addr][1]=="C":
                stats_c_labels=stats_c_labels+1
            else:
                stats_d_labels=stats_d_labels+1

            if args.style == "asm":
                do_write(";--------------------------------------")
                do_write()
                tmp_str=f'{labelname:40} ; {" ":8} {xrefstr}'
                if args.xref == "on":
                    for tmp in labels[program_counter]:
                        tmp_str=tmp_str+f'{hexstyle}{tmp:X} '
                do_write(tmp_str)
            else:
                do_write(
                    ";----------------------------------------------------------------------------"
                )
                do_write("")
                tmp_str=f'{"":24}     {labelname:30} ; {xrefstr}'
                if args.xref == "on":
                    for tmp in labels[program_counter]:
                        tmp_str=tmp_str+f"0x{tmp:X} "
                do_write(tmp_str)

def split_string(input_string, delimiters):
    # Create a regex pattern with the delimiters
    regex_pattern = '|'.join(map(re.escape, delimiters))
    # Use re.split to split the input_string based on the pattern
    return re.split(regex_pattern, input_string)

def _register_string(found_bytes, start, end):
    """
    Register a discovered string into the global tracking structures.
    """
    try:
        s = found_bytes.decode('ascii', errors='replace')
    except Exception:
        return

    # Only register if it looks like real text (has at least a few letters)
    if not re.search(r"[A-Za-z]{2,}", s):
        return

    abs_start = code_org + start
    abs_end   = code_org + end

    # Determine the terminator byte (the byte just before 'end' in bin_data, if applicable)
    term_byte = bin_data[end - 1] if end <= len(bin_data) else 0

    quoted = f'"{s}"'
    str_locations[abs_start] = quoted
    str_sizes[abs_start] = end - start
    strings_with_locations.append((quoted, start, end))

    if args.debug:
        print(f'String found at {hex(abs_start)}: {quoted} (term={hex(term_byte)})')

    mark_handled(abs_start, end - start - 1, "S")


def findstring(memstart, memend):
    """
    Scan binary data for strings, handling three terminator types:
      - 0x00  (null)
      - 0x0D  (CR / decimal 13)
      - 0x80+ (last char of string has bit 7 set, i.e. ASCII + 0x80)
    """
    i = memstart
    data = bin_data[memstart:memend]
    data_len = len(data)

    print_progress_bar(0, data_len, prefix='    Progress:', suffix='Complete', length=50)

    while i < data_len:
        print_progress_bar(i, data_len, prefix='    Progress:', suffix='Complete', length=50)

        byte = data[i]

        # Skip non-printable, non-string-starting bytes
        if not (0x20 <= byte <= 0x7E) and not (0xA0 <= byte <= 0xFE):
            i += 1
            continue

        # Try to collect a string starting here
        j = i
        found = bytearray()

        while j < data_len:
            b = data[j]

            if b in terminator_list:
                # Null or CR terminator — include terminator in position tracking, stop collecting
                if len(found) >= min_length:
                    _register_string(found, i, j + 1)  # +1 to include the terminator
                found = bytearray()
                j += 1
                break

            elif 0xA0 <= b <= 0xFE:
                # ASCII + 0x80 terminator — the character itself is the last char
                # Strip the high bit to get the printable ASCII character
                found.append(b & 0x7F)
                if len(found) >= min_length:
                    _register_string(found, i, j + 1)
                found = bytearray()
                j += 1
                break

            elif 0x20 <= b <= 0x7E:
                # Normal printable ASCII — keep collecting
                found.append(b)
                j += 1

            else:
                # Non-printable, non-terminator — string ends here without a clean terminator
                if len(found) >= min_length:
                    _register_string(found, i, j)
                found = bytearray()
                j += 1
                break

        i = j

    print_progress_bar(data_len, data_len, prefix='    Progress:', suffix='Complete', length=50)


def main():
    global args, bin_data, code_org, code_min, end_of_code, endaddress, readsize
    global xrefstr, asm_file, program_counter, decode_buffer, asm_type_id
    global hexstyle, commentlevel, explainlevel, stay_in_code, stats_loc
    global stats_c_labels, stats_d_labels, stats_labels

    #------============ Main Area ============------
    #
    display_version_info()

    # First, lets get our parameters sorted out:
    args = parse_arguments()

    # Now check the command line arguments to make sure they are valid
    validate_arguments(args)

    code_org = to_number(args.loadaddress)

    if args.xref == "on":
        xrefstr = "XREF: "
    else:
        xrefstr = ""

    if to_number(args.endaddress)==0:
        # endaddress=len(bin_data)
        readsize=-1
    else:
        # print(hex(code_org))
        endaddress=to_number(args.endaddress)-code_org
        readsize=endaddress
        if (endaddress)<0:
            print("Error: End address is less than start address")
            sys.exit(1)

    # Load binary file
    debug(f"Reading: {readsize} bytes")

    try:
        with open(args.filename, "rb") as f:
            bin_data = f.read(readsize)
        print(f"Disassembling {args.filename}: {len(bin_data)} bytes\n")
    except IOError:
        print("Error: Could not read file ", args.filename)
        sys.exit(1)

    # Recalculate end address
    if to_number(args.endaddress)==0:
        endaddress=len(bin_data)
        readsize=-1
    else:
        # print(hex(code_org))
        endaddress=to_number(args.endaddress)-code_org
        readsize=endaddress
        if (endaddress)<0:
            print("Error: End address is less than start address")
            sys.exit(1)

    print_progress_bar(0, len(bin_data), prefix='Loading code:', suffix='Complete', length=50)

    # Copy the binary file to the proper memory location and for processing
    loc=0
    while loc < endaddress: #len(bin_data):
        print_progress_bar(loc, endaddress, prefix='Loading code:', suffix='Complete', length=50)
        code[code_org+loc][0]=bin_data[loc] # Binary data
        code[code_org+loc][1]="" # Code Type
        code[code_org+loc][2]="" # Label identification pass 1
        code[code_org+loc][3]="" # Label identification pass 2
        loc += 1
    print_progress_bar(loc, endaddress, prefix='Loading code:', suffix='Complete', length=50)
    print()
    #Add 1 extra line of padding because max(code) causes breaking. Grrr. Grumble, Grumble.
    code[code_org+loc][0]=0
    code[code_org+loc][1]=""
    code[code_org+loc][2]=""
    code[code_org+loc][3]=""

    print("\nPass 1: Identify addressable areas")
    decode_buffer = bytearray(6)

    code_min = min(code)
    loc = code_min
    end_of_code=max(code)

    while loc <= end_of_code:
        print_progress_bar(loc, end_of_code, prefix='    Progress:', suffix='Complete', length=50)
        #Build a decoding buffer
        codesize = min(4, end_of_code-loc)
        for loop in range(0,codesize):
            decode_buffer[loop] = code[loop+loc][0]
        b = z80.decode(decode_buffer, 0)
        data_addr = 0
        if b.op.name == "LD":
            # print("LD process")
            data_addr = handle_data(b)
            if data_addr is not None:  # So something like LD A,(BC) or LD A,B
                tmp = z80.disasm(b)
                tmp_data_addr = handle_data(b)
                tmp_addr = hex(handle_data(b))
                # print(hex(tmp_data_addr))
                if is_in_code(tmp_data_addr):
                    mark_handled(tmp_data_addr, 1, "D")
                    update_xref(tmp_data_addr, loc)
        elif (b.op.name in ("JR", "CALL", "JP", "DJNZ")) and (b.operands[0][0] is not b.operands[0][0].REG_DEREF):
            jump_addr = handle_jump(b, loc)
            if (jump_addr and (jump_addr not in labels)):  # Its a jump, but area is already data
                # debug("JP to ",hex(jump_addr))
                # update_label_name(jump_addr,"C")
                mark_handled(jump_addr, 1, "C")
                # mark_handled(loc, 1, "C")
                update_xref(jump_addr, loc)
            elif b.op is b.op.RET:
                mark_handled(loc, 1, "C")
        loc += b.len
    print_progress_bar(endaddress, endaddress, prefix='    Progress:', suffix='Complete', length=50)


    # dump_code_array("Pre pass 2",0xd8dc)
    #//TODO: Reimpliment
    print("\nPass 2: Search for strings")
    start = 0
    end = endaddress

    # Enforce the stay_in_code by not looking for strings
    if not args.stay_in_code:
        findstring(start, end)

    print("\nPass 3: Build code structure")
    loc = code_min
    last = "C"
    print_progress_bar(loc-code_org, endaddress, prefix='    Progress:', suffix='Complete', length=50)
    while loc <= end_of_code:
        print_progress_bar(loc-code_org, endaddress, prefix='    Progress:', suffix='Complete', length=50)
        code[loc][1] = code[loc][1] or last
        last = code[loc][1]
        loc += 1

    # dump_code_array()

    print("\nPass 4: Validate labels")
    """
    This pass is functionally the same as for pass 5, mostly to build the final labels.
    No code is output.
    """

    loc = 0

    if args.labelsfile:
        print(f"\n    Loading labels file: {args.labelsfile}... ",end="")
        load_labels(args.labelsfile)
        print("Done!",end="")
        if args.quiet:
            print("\n")

    if args.templatefile is not None:
        print(f"\n    Loading template file: {args.templatefile}...",end="")
        process_template(args.templatefile)
        print(" Done!")
        if args.quiet:
            print("\n")


    program_counter=code_min
    print_progress_bar(program_counter-code_org, endaddress, prefix='    Progress:', suffix='Complete', length=50)

    # dump_code_array()
    while program_counter < end_of_code:
        print_progress_bar(program_counter-code_org, endaddress, prefix='    Progress:', suffix='Complete', length=50)
        # Build a decoding buffer
        codesize = min(4, end_of_code - program_counter)
        for loop in range(0,codesize):
            decode_buffer[loop] = code[loop+program_counter][0]
        b = z80.decode(decode_buffer, 0)

        # Next, handle labels
        if (program_counter in labels) or (program_counter in template_labels):
            if (program_counter in template_labels):
                labelname=template_labels[program_counter]
            else:
                labelname=lookup_label(program_counter,1)
            printed_labels[program_counter]=labelname
            code[program_counter][3]=labelname

        if identified(program_counter) == "D" and (program_counter in str_locations):
            #Its a string!
            program_counter += str_sizes[program_counter]
        elif identified(program_counter) == "D":
            if is_in_code(program_counter):
                tmp = get_from_code(program_counter,0) #code[loc][0]
                out_tmp = (
                    f'"{chr(tmp)}"'
                    if 31 < tmp < 127
                    else (
                        f"('{chr(tmp - 0x80)}') + {hexstyle}80" if 31 < (tmp - 0x80) < 127 else hex(tmp)
                    )
                )
                program_counter += 1
        elif identified(program_counter) == "Dp":
            if is_in_code(program_counter):
                tmp = get_from_code(program_counter,0) #code[loc][0]
                out_tmp = (
                    f'"{chr(tmp)}"'
                    if 31 < tmp < 127
                    else (
                        f"('{chr(tmp - 0x80)}') + {hexstyle}80" if 31 < (tmp - 0x80) < 127 else hex(tmp)
                    )
                )
                # print(out_tmp)
                program_counter += 1
        elif identified(program_counter) == "C":
            b = z80.decode(decode_buffer, 0)
            conds = z80.disasm(b).split(",")[0] + ","

            # The next sections are tweaks to reprocess certain opcodes, usually for address and number changes
            if b.op in (b.op.JR, b.op.DJNZ):
                jump_addr = handle_jump(b, program_counter)
                this_opcode = b.op.name
                if len(z80.disasm(b).split(",")) > 1:  # conditional jumps and calls
                    this_opcode = z80.disasm(b).split(",")[0] + ","
                if jump_addr:
                    tmp = f"{this_opcode} " + lookup_label(jump_addr)
                    program_counter += b.len
            elif (b.op in (b.op.JP, b.op.CALL) and b.operands[0][0] is not b.operands[0][0].REG_DEREF):
                jump_addr = handle_jump(b, program_counter)
                if jump_addr is not None:
                    this_opcode = b.op.name
                    if len(z80.disasm(b).split(",")) > 1:  # conditional jumps and calls
                        this_opcode = z80.disasm(b).split(",")[0] + ","
                    tmp = f"{this_opcode} " + lookup_label(jump_addr)
                    program_counter += b.len
                else:
                    # Things like JP (IX) come here
                    program_counter += b.len
            elif b.op is b.op.LD:  # and b.operands[0][0] is not b.operands[0][0].REG_DEREF:
                data_addr = handle_data(b)
                if data_addr is None:  # So something like LD A,(BC) or LD A,B
                    tmp=process_hextype(z80.disasm(b))
                    program_counter += b.len
                else:
                    tmp = z80.disasm(b).replace(f'0x{data_addr:04x}',lookup_label(data_addr,1))
                    tmp_data_addr = handle_data(b)
                    tmp_addr = hex(handle_data(b))
                    if is_in_code(tmp_data_addr):
                        ld_label = lookup_label(handle_data(b))
                        # print("---->",hex(program_counter),ld_label,hex(handle_data(b)),code[handle_data(b)][2])
                        labelled = tmp.replace(
                            tmp_addr, ld_label
                        )  # Convert inline hex to L_xxxx label
                        # print(labelled)
                    else:
                        labelled = process_hextype(tmp)
                    str_for_comment = ""
                    if data_addr in labels:
                        if handle_data(b) in str_locations:
                            str_for_comment = (
                                " - References: " + str_locations[handle_data(b)]
                            )
                    program_counter += b.len

            else:
                program_counter += b.len
        else:
            # At this point we fell through everything, so its probably a string. Just increment
            program_counter += 1

    # Final tidy-ups. This best done here. Doing it early may break relative label calculation and
    # cause some labels to not be auto-generated.

    # Scan for characters that aren't printable but marked as strings, reflag these back to data.
    for loop in range(code_min,end_of_code):
        if code[loop][1]=="S" and code[loop][0]<32 and not is_terminator(code[loop][0]):
            code[loop][1]="D"
        #Also finalize the label names from pass 2
        code[loop][2]=code[loop][3]

    # Now, reset areas marked as strings (or data), but with no data labels.
    strflag=0
    for loop in range(code_min,end_of_code):
        if code[loop][2]!="": # We've got a label, so its probably correctly referencing a string
            strflag=1
        if code[loop][1]!="C" and strflag==0: # We've not in a data area, but have somthing thats marked as not code, so reset to code
            code[loop][1]="C"
        if strflag==1 and code[loop][1]=="C": # We were in a data area, but now we have code, so reset the flag
            strflag=0
        # code[loop][2]=code[loop][3]

    print_progress_bar(program_counter-code_org, endaddress, prefix='    Progress:', suffix='Complete', length=50)

    if args.debug:
        dump_code_array()
    # -- Pass 5 --

    print("\nPass 5: Produce final listing")
    #Move temp labels into the main labels for output
    #Finalise the labelling

    output_version_info()

    # Print the used external EQUs (with nice formatting)
    # First find the longest label, so we can format nicely.
    maxlen=0
    for loop in extern_labels:
        debug(f'{extern_labels[loop][0]} called {extern_labels[loop][1]} times')
        if extern_labels[loop][1]>0:
            if len(extern_labels[loop][0])>maxlen:
                maxlen=len(extern_labels[loop][0])

    do_write("; Define labels for external calls")

    # Now print the labels, but only those that were called.
    for loop in extern_labels:
        # print(f'{extern_labels[loop][0]} called {extern_labels[loop][1]} times')
        if extern_labels[loop][1]>0:
            do_write(f'{extern_labels[loop][0].ljust(maxlen)} equ {hex(loop)}')
    do_write("\n\n")

    # Print the org statement
    program_counter=code_min
    if args.style == "asm":
        do_write(f"    org {hexstyle}{code_org:x}\n")
    else:
        do_write(f"     org {hexstyle}{code_org:x}\n")

    # print_progress_bar(0, endaddress, prefix='    Progress:', suffix='Complete', length=50)
    while program_counter < end_of_code:
        # if 0xca80 < program_counter <0xca93:
        #     dump_code_array("--->",program_counter)
        print_progress_bar(program_counter, end_of_code, prefix='    Progress:', suffix='Complete', length=50)
        # Build a decoding buffer
        codesize = min(4, end_of_code - program_counter)
        for loop in range(0,codesize):
            decode_buffer[loop] = code[loop+program_counter][0]
        b = z80.decode(decode_buffer, 0)

        # Handle comments
        comment=""
        if (program_counter in comment_labels):
            comment=f'; {comment_labels[program_counter]}'

        # Next, handle labels
        if (program_counter in labels) or (program_counter in template_labels):
            if (program_counter in template_labels):
                labelname=template_labels[program_counter]

            else:
                labelname=lookup_label(program_counter,1)

            if code[program_counter][1]=="C":
                stats_c_labels=stats_c_labels+1
                # stay_in_code=True
            else:
                stats_d_labels=stats_d_labels+1

            tmpl=labelname+":"
            if args.style == "asm":
                do_write(";--------------------------------------")

                tmp_str=f'{tmpl:37} ; {xrefstr}'
                if args.xref == "on":
                    for tmp in labels[program_counter]:
                        tmp_str=tmp_str+f'{hexstyle}{tmp:X} '
                do_write(tmp_str)
                if (comment!=""):
                    do_write(comment)

            else:
                do_write(
                    ";----------------------------------------------------------------------------"
                )
                do_write("")
                tmp_str=f'{"":24}     {tmpl:30} ; {xrefstr}'
                if args.xref == "on":
                    for tmp in labels[program_counter]:
                        tmp_str=tmp_str+f"0x{tmp:X} "
                do_write(tmp_str)
                if (comment!=""):
                    do_write(comment)


        #Next, process code and data
        if identified(program_counter) == "S":
            # check for the first way we gathered strings
            if program_counter in str_locations:
                orig=program_counter
                a=str_locations[program_counter]
                strlen=len(a)-2 #-2 because its quoted
                b=a[0]+a[1:strlen+1].replace('"', '",34,"').replace("\\", f'", {hexstyle}5c, "')

                # Now, we check strings for ending with breaking terminators, eg quotes or slashes that would be treated as escaping characters.
                char_data=a[1:len(a)-1]
                d=""
                for strtmp in range(0,len(char_data)):
                    if strtmp==len(char_data)-1:
                        t=char_data[strtmp].replace('"', '",34').replace("\\", f'", {hexstyle}5c')
                        if t==char_data[strtmp]:
                            t=t+'"'
                        d=d+t
                    else:
                        d=d+char_data[strtmp].replace('"', '",34,"').replace("\\", f'", {hexstyle}5c, "')

                m=program_counter+strlen
                if commentlevel==0:
                    addcomment="; "
                else:
                    addcomment=""

                # program_counter=m
                if m<=0xffff:
                    #Now check for end of string being (1) a string, and (2) a terminator
                    if identified(m)=="S" and is_terminator(code[m][0]):
                        code_output(orig,f'DEFB {b}{decode_terminator(code[m][0])}',list_address,f'{addcomment}{hexstyle}{orig:x} to {hexstyle}{(orig+len(a)+1):x}')
                        program_counter += len(a)-1
                    elif identified(m)=="S" and not is_terminator(code[m][0]):
                        # No terminator, just dump the string
                        code_output(orig,f'DEFB {a}',list_address,f'{addcomment}{hexstyle}{orig:x} to {hexstyle}{orig+len(a)-2:x}')
                        program_counter += len(a)-1
                    else:
                        code_output(orig,f'DEFB "{d}',list_address,f'{addcomment}{hexstyle}{orig:x} to {hexstyle}{orig+len(a)-2:x}')
                        program_counter += len(a)-2
            else:
                # It wasn't already handled as a string, so lets try and figure out what it is
                tmp_array = bytearray()
                tmp_array_index=0
                src_array_index=program_counter
                result=""
                # print("1:",hex(src_array_index))
                while (identified(src_array_index) == "S") and not is_terminator(code[src_array_index][0]) and code[src_array_index][2]=="":
                    tmp_array.append(code[src_array_index][0])
                    src_array_index += 1
                    tmp_array_index +=1

                result=build_strings_from_binary_data(tmp_array)
                str_len=len(result)
                #--------------------------------
                #FIXME: Something in here is breaking labels after a string, probably one of the increments
                # So its adding code area to the string if the string isn't terminated, but the area is marked as code.
                # !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
                if str_len>0:
                    result=result[0].replace('"', '",34,"').replace("\\", '", 0x5c, "')
                    # if  0xf77b < program_counter < 0xf79c:
                    #     print("----> 1-",hex(program_counter),identified(program_counter))
                    # program_counter=program_counter+str_len
                    if identified(program_counter)=="S":
                        if commentlevel==0:
                            addcomment="; "
                        else:
                            addcomment=""

                        code_output(program_counter,f'DEFB "{result}{decode_terminator(code[program_counter+str_len][0])}',list_address,f'{addcomment}{hexstyle}{program_counter:x} to {hexstyle}{(program_counter+str_len):x}')
                        # Bump for terminator
                        # print(f'Bump 4 {hex(program_counter)}-->{hex(program_counter+str_len)}')
                        program_counter +=len(result)+1
                    else:
                        #Probably never called, but better safe etc etc
                        code_output(program_counter,f'DEFB "{result}"',list_address)
                elif (identified(program_counter) == "S") and (code[program_counter][0]>0x80) and not is_terminator(code[program_counter][0]):

                    result=hex(code[program_counter][0])

                    code_output(program_counter-str_len,f'DEFB {result}',list_address)
                    program_counter +=1 #str_len
                else:
                    code_output(program_counter-str_len,f'DEFB {hexstyle}{(code[program_counter][0]):x}',list_address)
                    program_counter +=1
        elif identified(program_counter) == "D" and (program_counter in str_locations):
            # It's a string!
            code_output(
                program_counter, "DEFB " + str_locations[program_counter], list_address
            )
            program_counter += str_sizes[program_counter]
        elif identified(program_counter) in ("D", "Db"):
            if is_in_code(program_counter):
                tmp = get_from_code(program_counter,0) #code[loc][0]
                out_tmp = (
                    f'"{chr(tmp)}"'
                    if 31 < tmp < 127
                    else (
                        f"('{chr(tmp - 0x80)}') + {hexstyle}80" if 31 < (tmp - 0x80) < 127 else hex(tmp)
                    )
                )
                #BUG: Causes defb 01 01 on -c 0
                if commentlevel==0:
                    out_tmp="; "+out_tmp
                code_output(program_counter, f"DEFB {hexstyle}{tmp:x}", list_address, f'{out_tmp}')
                # debug("PC Bump")
                program_counter += 1 #FIXME - tripping PC too much?
        elif identified(program_counter) == "Dw":
            if is_in_code(program_counter):
                tmpl = get_from_code(program_counter,0) #Low byte
                tmph = get_from_code(program_counter+1,0) # High byte
                tmp = (tmph*0x100)+tmpl #make it a word
                out_tmp=""
                if commentlevel==0:
                    out_tmp="; "+out_tmp

                code_output(program_counter, f"DEFB {hexstyle}{tmp:x}", list_address, f'{out_tmp}')
                program_counter += 2
        elif identified(program_counter) == "Dp":
            if is_in_code(program_counter):
                tmpl = get_from_code(program_counter,0) #Low byte
                tmph = get_from_code(program_counter+1,0) #High byte
                tmp=((tmph*0x100)+tmpl) #make it a word
                labelname = lookup_label(tmp, 1)
                if (tmp in labels) or (tmp in template_labels):
                    if (tmp in template_labels):
                        labelname=template_labels[tmp]
                    else:
                        labelname=lookup_label(tmp,1)
                out_tmp = (
                    f'"{chr(tmpl)}"'
                    if 31 < tmpl < 127
                    else (
                        f"('{chr(tmpl - 0x80)}') + {hexstyle}80" if 31 < (tmpl - 0x80) < 127 else hex(tmpl)
                    )
                )
                out_tmp = out_tmp+" "+(
                    f'"{chr(tmph)}"'
                    if 31 < tmph < 127
                    else (
                        f"('{chr(tmph - 0x80)}') + {hexstyle}80" if 31 < (tmph - 0x80) < 127 else hex(tmph)
                    )
                )
                if labelname[0]!="0":
                    out_tmp=f"Pointer to {labelname} ({hex(tmp)})"
                #BUG: Causes defb 01 01 on -c 0
                if commentlevel==0:
                    out_tmp="; "+out_tmp
                code_output(program_counter, f"DEFB {labelname}", list_address, f'{out_tmp}')
                program_counter += 2 #FIXME - tripping PC too much?
        elif identified(program_counter) == "C": # or (stay_in_code and identified(program_counter)!="C"):
            b = z80.decode(decode_buffer, 0)
            conds = z80.disasm(b).split(",")[0] + ","
            if b.op in (b.op.JR, b.op.DJNZ):
                jump_addr = handle_jump(b, program_counter)
                djnz_addr=lookup_label(jump_addr)
                this_opcode = b.op.name

                if len(z80.disasm(b).split(",")) > 1:  # conditional jumps and calls
                    this_opcode = z80.disasm(b).split(",")[0] + ","
                if jump_addr is not None:
                    if djnz_addr[0]=="0": # It's not a label, so we need to reformat
                        if jump_addr>=0:
                            oper="+"
                        else:
                            oper=""
                        # Relative addresses are either -127 to +128
                        # Assembler directives are usually something like $+10 or $-15
                        # where $ is the current location, so this code adds the operator
                        # if its positive
                        tmp=f"{this_opcode} ${oper}{handle_jump(b,program_counter,True)} "

                    else:
                        if "," in this_opcode: # Fixup for JR nz, ADDR so this removes the space if it's a conditional JR
                            tmp = f"{this_opcode}" + lookup_label(jump_addr)
                        else:
                            tmp = f"{this_opcode} " + lookup_label(jump_addr)

                    code_output(
                        program_counter,
                        tmp,
                        list_address,
                        explain.code(tmp,explainlevel),
                        add_extra_info(decode_buffer),
                    )
                    program_counter += b.len
                else:
                    print(hex(program_counter),z80.disasm(b))
                    program_counter += b.len
            elif b.op is b.op.CP and b.operands[0][0]==b.operands[0][0].IMM:
                tmp=process_hextype(z80.disasm(b))
                code_output(
                    program_counter,
                    tmp,
                    list_address,
                    explain.code(z80.disasm(b),explainlevel),
                    add_extra_info(decode_buffer),
                )
                program_counter += b.len
            elif (
                b.op in (b.op.JP, b.op.CALL)
                and b.operands[0][0] is not b.operands[0][0].REG_DEREF
            ):
                jump_addr = handle_jump(b, program_counter)
                if jump_addr is not None:
                    this_opcode = b.op.name
                    if len(z80.disasm(b).split(",")) > 1:  # conditional jumps and calls
                        this_opcode = z80.disasm(b).split(",")[0] + ","
                    if "," in this_opcode: # Fixup for JR nz, ADDR so this removes the space if it's a conditional JR
                        tmp = f"{this_opcode}" + lookup_label(jump_addr)
                    else:
                        tmp = f"{this_opcode} " + lookup_label(jump_addr)
                    if jump_addr in extern_labels:
                        added_comment=extern_labels[jump_addr][2]
                        code_output(
                            program_counter,
                            tmp,
                            list_address,
                            explain.code(z80.disasm(b),explainlevel),
                            add_extra_info(decode_buffer),
                        )
                        # Do the multi comment thing
                        for multi_comment in added_comment.split('\\n'):
                            # print(added_comment.split('\\n'))
                            code_output(
                                program_counter,
                                f'; {multi_comment}',
                                False,"","",True
                            )
                    else:
                        code_output(
                            program_counter,
                            tmp,
                            list_address,
                            explain.code(z80.disasm(b),explainlevel),
                            add_extra_info(decode_buffer),
                        )
                    program_counter += b.len
                else:
                    #It's something like JP (IY)
                    tmp=z80.disasm(b)
                    if "+0)" in tmp:
                        tmp=tmp.split("+0)")[0]+")" #The code library produces a JP (IY+0) which while techically ok, isn't understood by many assemblers.
                    code_output(
                        program_counter,
                        tmp,
                        list_address,
                        explain.code(z80.disasm(b),explainlevel),
                        add_extra_info(decode_buffer),
                    )
                    program_counter += b.len
            elif b.op is b.op.LD:  # and b.operands[0][0] is not b.operands[0][0].REG_DEREF:
                # debug("C2 - 3")
                data_addr = handle_data(b)
                if data_addr is None:  # So something like LD A,(BC) or LD A,B
                    tmp=process_hextype(z80.disasm(b))
                    code_output(
                        program_counter,
                        tmp,
                        list_address,
                        explain.code(z80.disasm(b),explainlevel),
                        add_extra_info(decode_buffer),
                    )
                    program_counter += b.len
                else:
                    debug(f'{hex(data_addr)} = {(data_addr in printed_labels)}')
                    tmp = z80.disasm(b).replace(f'0x{data_addr:04x}',lookup_label(data_addr,1))
                    tmp_data_addr = handle_data(b)
                    tmp_addr = hex(handle_data(b))
                    if is_in_code(tmp_data_addr):
                        ld_label = lookup_label(handle_data(b))
                        labelled = tmp.replace(
                            tmp_addr, ld_label
                        )  # Convert inline hex to L_xxxx label
                    else:
                        labelled = process_hextype(tmp)
                    str_for_comment = ""
                    if data_addr in labels:
                        if handle_data(b) in str_locations:
                            str_for_comment = (
                                " - References: " + str_locations[handle_data(b)]
                            )
                    if commentlevel==0:
                        code_output(
                            program_counter,
                            labelled,
                            list_address,
                            "", #explain.code(labelled,explainlevel) + " " + str_for_comment,
                            add_extra_info(decode_buffer),
                        )
                    else:
                        code_output(
                            program_counter,
                            labelled,
                            list_address,
                            explain.code(labelled,explainlevel) + " " + str_for_comment,
                            add_extra_info(decode_buffer),
                        )
                    program_counter += b.len
            else:
                tmp=z80.disasm(b)
                if asm_type_id==3:
                    tmp=tmp.replace("0x","&")
                code_output(
                    program_counter,
                    tmp,
                    list_address,
                    explain.code(z80.disasm(b),explainlevel),
                    add_extra_info(decode_buffer),
                )
                program_counter += b.len
        else:
            # program_counter += b.len
            program_counter += 1
    print_progress_bar(end_of_code, end_of_code,prefix='    Progress:', suffix='Complete', length=50)
    print()
    if args.outfile:
        print(f"\n{args.outfile} created!")

    print()
    print("Lines of code:",stats_loc)
    print("Code Labels:",stats_c_labels)
    print("Data Labels:",stats_d_labels)
    if args.debug:
        dump_code_array()


if __name__ == "__main__":
    main()
