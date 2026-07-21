import os
import sys
import math
import hashlib
import argparse
import re
import datetime
import threading
import webbrowser
from collections import Counter

try:
    import pefile
except ImportError:
    print("Warning: 'pefile' library not installed. PE analysis will be unavailable.")
    pefile = None

try:
    import colorama
    from colorama import Fore, Back, Style
    colorama.init(autoreset=True)
except ImportError:
    # Mock class to disable coloring if colorama is not available
    class MockColor:
        def __getattr__(self, name):
            return ""
    Fore = Back = Style = MockColor()

try:
    import puremagic
except ImportError:
    puremagic = None

# Flask imports for Web GUI
try:
    from flask import Flask, request, jsonify, render_template
    from werkzeug.utils import secure_filename
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False

# Tkinter and CustomTkinter imports for Desktop GUI
try:
    import customtkinter
    from tkinter import filedialog
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False


# Comprehensive set of suspicious APIs commonly used by malware
SUSPICIOUS_APIS = {
    "VirtualAlloc": "Allocates virtual memory (often used for injection / shellcode execution)",
    "VirtualAllocEx": "Allocates virtual memory in a remote process (injection)",
    "VirtualProtect": "Changes memory page protection (often used to execute shellcode)",
    "VirtualProtectEx": "Changes memory protection in a remote process",
    "WriteProcessMemory": "Writes memory to a remote process (injection/hollowing)",
    "CreateRemoteThread": "Executes code in another process's context (injection)",
    "CreateRemoteThreadEx": "Executes code in another process's context with attributes",
    "NtCreateThreadEx": "Undocumented API to create a thread in a remote process",
    "QueueUserAPC": "Queues an Asynchronous Procedure Call to hijack thread execution",
    "SetThreadContext": "Modifies registers of a thread (process hollowing)",
    "GetThreadContext": "Reads registers of a thread (process hollowing)",
    "OpenProcess": "Opens a handle to a process (used for injection or termination)",
    "SuspendThread": "Suspends thread execution (process hollowing)",
    "ResumeThread": "Resumes suspended thread execution (process hollowing)",
    
    # Process Execution & Spawning
    "CreateProcessA": "Spawns a new process (command execution)",
    "CreateProcessW": "Spawns a new process (command execution)",
    "WinExec": "Runs a command-line program (legacy, but common in malware)",
    "ShellExecuteA": "Opens/runs a file or command",
    "ShellExecuteW": "Opens/runs a file or command",
    "cmd.exe": "Command-line interpreter execution",
    "powershell.exe": "PowerShell command execution",
    
    # Evasion, Anti-Debugging, and Anti-VM
    "IsDebuggerPresent": "Checks if the process is being debugged",
    "CheckRemoteDebuggerPresent": "Checks if a debugger is attached to this or a remote process",
    "OutputDebugStringA": "Sends a string to the debugger (used for anti-debug or logging)",
    "OutputDebugStringW": "Sends a string to the debugger",
    "GetTickCount": "Gets system uptime (used for timing-based anti-debugging/anti-VM)",
    "QueryPerformanceCounter": "Gets high-resolution time (used for timing-based anti-analysis)",
    "Sleep": "Delays execution (used to bypass sandbox analysis runtimes)",
    "FindWindowA": "Searches for window titles (used to detect debugger/analysis tools)",
    "FindWindowW": "Searches for window titles (used to detect debugger/analysis tools)",
    
    # Networking & Command and Control (C2)
    "InternetOpenA": "Initializes WinINet functions for internet access",
    "InternetOpenW": "Initializes WinINet functions for internet access",
    "InternetConnectA": "Establishes a connection to an HTTP/FTP site",
    "InternetConnectW": "Establishes a connection to an HTTP/FTP site",
    "HttpOpenRequestA": "Creates an HTTP request handle",
    "HttpOpenRequestW": "Creates an HTTP request handle",
    "HttpSendRequestA": "Sends HTTP request to the server",
    "HttpSendRequestW": "Sends HTTP request to the server",
    "InternetReadFile": "Downloads payload/data from the internet",
    "InternetWriteFile": "Uploads payload/data to the internet",
    "URLDownloadToFileA": "Downloads a file directly from a URL to disk",
    "URLDownloadToFileW": "Downloads a file directly from a URL to disk",
    "socket": "Creates a socket for network communication",
    "connect": "Connects to a remote host (C2 communication)",
    "send": "Sends data over network socket",
    "recv": "Receives data over network socket",
    "WSAStartup": "Initializes Windows Sockets",
    
    # Information Stealing & Spyware
    "GetAsyncKeyState": "Determines keystroke state (keylogger)",
    "GetKeyState": "Gets keystroke state (keylogger)",
    "SetWindowsHookExA": "Installs an application-defined hook (keylogger/spyware)",
    "SetWindowsHookExW": "Installs an application-defined hook (keylogger/spyware)",
    "CryptAcquireContextA": "Initializes CryptoAPI (often used for encrypting stolen data)",
    "CryptAcquireContextW": "Initializes CryptoAPI (often used for encrypting stolen data)",
    "CryptDecrypt": "Decrypts data (ransomware or encrypted config)",
    "CryptEncrypt": "Encrypts data (ransomware or encrypted config)",
    
    # Persistence & Registry
    "RegCreateKeyExA": "Creates or opens a registry key",
    "RegCreateKeyExW": "Creates or opens a registry key",
    "RegSetValueExA": "Writes a value to registry (commonly for startup persistence 'Run' keys)",
    "RegSetValueExW": "Writes a value to registry (commonly for startup persistence 'Run' keys)",
    
    # Resource Handling
    "FindResourceA": "Finds a resource in a PE file (often where encrypted shellcode is hidden)",
    "FindResourceW": "Finds a resource in a PE file",
    "LoadResource": "Loads a resource into memory",
    "LockResource": "Gets pointer to a resource in memory",
}


def calculate_entropy(data):
    """Calculate the Shannon entropy of a byte string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counter = Counter(data)
    for count in counter.values():
        p_x = count / length
        entropy += - p_x * math.log2(p_x)
    return entropy


def format_bytes(size_in_bytes):
    """Format file size into human-readable format."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_in_bytes < 1024.0:
            return f"{size_in_bytes:.2f} {unit}"
        size_in_bytes /= 1024.0
    return f"{size_in_bytes:.2f} PB"


def extract_strings(data, min_length=4):
    """Generator to yield all ASCII and UTF-16 Unicode strings from binary data."""
    # ASCII strings: Match visible characters in range [0x20, 0x7E]
    ascii_re = re.compile(br'[\x20-\x7e]{' + str(min_length).encode() + b',}')
    # Unicode strings (UTF-16 LE): ASCII characters separated by a null byte
    unicode_re = re.compile(br'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + b',}')
    
    for match in ascii_re.finditer(data):
        try:
            yield match.group().decode('ascii'), match.start(), 'ASCII'
        except Exception:
            continue
            
    for match in unicode_re.finditer(data):
        try:
            yield match.group().decode('utf-16le'), match.start(), 'Unicode'
        except Exception:
            continue


def get_file_hashes(data):
    """Calculate MD5, SHA-1, and SHA-256 hashes of data."""
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    return md5, sha1, sha256


def parse_pe_file(file_path):
    """Parse PE file and return structured dict or None."""
    if pefile is None:
        return {"error": "pefile library not installed."}
    
    pe = None
    try:
        pe = pefile.PE(file_path)
    except pefile.PEFormatError:
        return None  # Not a valid PE file
    except Exception as e:
        return {"error": f"Error parsing PE file: {e}"}
        
    try:
        details = {}
        # Arch
        is_64bit = pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
        details["arch"] = "x64 (PE32+)" if is_64bit else "x86 (PE32)"
        
        # Compile Time
        try:
            compile_time_val = pe.FILE_HEADER.TimeDateStamp
            compile_time = datetime.datetime.fromtimestamp(compile_time_val, tz=datetime.timezone.utc)
            compile_time_str = compile_time.strftime('%Y-%m-%d %H:%M:%S UTC')
        except Exception:
            compile_time_str = "Invalid compile time (could be forged/obfuscated)"
        details["compile_time"] = compile_time_str
        details["num_sections"] = pe.FILE_HEADER.NumberOfSections
        
        # Sections
        sections = []
        packed_indicator = False
        for section in pe.sections:
            name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
            virt_addr = f"0x{section.VirtualAddress:08X}"
            virt_size = f"0x{section.Misc_VirtualSize:08X}"
            raw_size = f"0x{section.SizeOfRawData:08X}"
            
            sect_data = section.get_data()
            sect_entropy = calculate_entropy(sect_data)
            characteristics = f"0x{section.Characteristics:08X}"
            
            is_suspicious_name = any(packed_name in name.upper() for packed_name in ["UPX", "ASPACK", "PECOMP", "MPRESS"])
            is_high_entropy = sect_entropy > 7.0
            is_medium_entropy = (6.0 < sect_entropy <= 7.0)
            
            if is_suspicious_name or is_high_entropy:
                packed_indicator = True
                
            sections.append({
                "name": name,
                "virt_addr": virt_addr,
                "virt_size": virt_size,
                "raw_size": raw_size,
                "entropy": sect_entropy,
                "characteristics": characteristics,
                "is_suspicious_name": is_suspicious_name,
                "is_high_entropy": is_high_entropy,
                "is_medium_entropy": is_medium_entropy
            })
        details["sections"] = sections
        details["packed_warning"] = packed_indicator
        
        # Imports
        imports_by_dll = {}
        suspicious_imports = []
        total_imports = 0
        
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT') and pe.DIRECTORY_ENTRY_IMPORT:
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                if not entry or not entry.dll:
                    continue
                dll_name = entry.dll.decode('utf-8', errors='ignore')
                imports_by_dll[dll_name] = []
                
                if entry.imports:
                    for imp in entry.imports:
                        total_imports += 1
                        if not imp:
                            continue
                        if imp.name:
                            func_name = imp.name.decode('utf-8', errors='ignore')
                        else:
                            func_name = f"Ordinal ({imp.ordinal})"
                        
                        # Check suspicious
                        is_suspicious = False
                        matched_func = None
                        for api in SUSPICIOUS_APIS:
                            if func_name.startswith(api):
                                is_suspicious = True
                                matched_func = api
                                break
                        
                        desc = SUSPICIOUS_APIS[matched_func] if is_suspicious else ""
                        
                        imp_data = {
                            "func": func_name,
                            "is_suspicious": is_suspicious,
                            "desc": desc
                        }
                        imports_by_dll[dll_name].append(imp_data)
                        if is_suspicious:
                            suspicious_imports.append({
                                "dll": dll_name,
                                "func": func_name,
                                "desc": desc
                            })
        details["imports_by_dll"] = imports_by_dll
        details["suspicious_imports"] = suspicious_imports
        details["total_imports"] = total_imports
        
        # Exports
        exports = []
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    exp_name = exp.name.decode('utf-8', errors='ignore')
                else:
                    exp_name = f"Ordinal {exp.ordinal}"
                exports.append({
                    "name": exp_name,
                    "address": f"0x{exp.address:08X}"
                })
        details["exports"] = exports
        
        return details
    finally:
        if pe is not None:
            pe.close()


def perform_analysis(file_path, min_len=4):
    """Performs static analysis on the file and returns a structured dictionary."""
    try:
        with open(file_path, 'rb') as f:
            file_data = f.read()
    except Exception as e:
        return {"error": f"Error reading file: {e}"}
        
    file_size = len(file_data)
    
    # MIME / Type detection
    mime_type = "Unknown"
    magic_desc = "Unknown"
    if puremagic:
        try:
            magic_matches = puremagic.magic_file(file_path)
            if magic_matches:
                best_match = magic_matches[0]
                mime_type = best_match.mime_type
                magic_desc = best_match.name
        except Exception:
            pass
            
    entropy = calculate_entropy(file_data)
    md5_hash, sha1_hash, sha256_hash = get_file_hashes(file_data)
    
    is_pe_magic = file_data.startswith(b'MZ')
    pe_details = None
    if is_pe_magic:
        pe_details = parse_pe_file(file_path)
        
    strings = list(extract_strings(file_data, min_length=min_len))
    strings_list = []
    for s, offset, encoding_type in strings:
        strings_list.append({
            "string": s,
            "offset": offset,
            "type": encoding_type
        })
        
    return {
        "file_path": os.path.abspath(file_path),
        "file_size": file_size,
        "magic_desc": magic_desc,
        "mime_type": mime_type,
        "entropy": entropy,
        "hashes": {
            "md5": md5_hash,
            "sha1": sha1_hash,
            "sha256": sha256_hash
        },
        "is_pe_magic": is_pe_magic,
        "pe_details": pe_details,
        "strings": strings_list
    }


def print_analysis_results(results, show_all_imports=False, show_strings=False, dump_strings_path=None, no_pe=False):
    """Prints the analysis results to the terminal with matching console colors."""
    if "error" in results:
        print(f"{Fore.RED}[!] {results['error']}")
        return

    # Basic Metadata
    print(f"{Fore.CYAN}======================================================================")
    print(f"{Fore.CYAN}                      BASIC FILE METADATA                             ")
    print(f"{Fore.CYAN}======================================================================")
    print(f"{Fore.GREEN}[+] Target File   : {Fore.WHITE}{results['file_path']}")
    print(f"{Fore.GREEN}[+] File Size     : {Fore.WHITE}{format_bytes(results['file_size'])} ({results['file_size']} bytes)")
    print(f"{Fore.GREEN}[+] Detected Type : {Fore.WHITE}{results['magic_desc']}")
    print(f"{Fore.GREEN}[+] MIME Type     : {Fore.WHITE}{results['mime_type']}")
    
    entropy = results['entropy']
    entropy_desc = ""
    entropy_color = Fore.WHITE
    if entropy > 7.2:
        entropy_color = Fore.RED
        entropy_desc = " (Extremely high - likely encrypted, packed, or contains large compressed assets)"
    elif entropy > 6.0:
        entropy_color = Fore.YELLOW
        entropy_desc = " (Moderately high - possible compression or packing)"
    else:
        entropy_color = Fore.GREEN
        entropy_desc = " (Normal/Low entropy - likely plain code or standard text)"
    print(f"{Fore.GREEN}[+] Shannon Entropy: {entropy_color}{entropy:.6f}{entropy_desc}")

    # Hashes
    hashes = results['hashes']
    print(f"\n{Fore.BLUE}--- Hashes ---")
    print(f"{Fore.GREEN}[+] MD5           : {Fore.WHITE}{hashes['md5']}")
    print(f"{Fore.GREEN}[+] SHA-1         : {Fore.WHITE}{hashes['sha1']}")
    print(f"{Fore.GREEN}[+] SHA-256       : {Fore.WHITE}{hashes['sha256']}")

    # PE Analysis
    if results['is_pe_magic']:
        if no_pe:
            print(f"\n{Fore.YELLOW}[i] File starts with MZ header, but PE analysis was skipped via --no-pe flag.")
        else:
            pe_details = results['pe_details']
            if pe_details is None:
                print(f"\n{Fore.YELLOW}[i] File is not a valid Windows PE binary (EXE/DLL/SYS).")
            elif "error" in pe_details:
                print(f"\n{Fore.RED}[!] {pe_details['error']}")
            else:
                print(f"\n{Fore.CYAN}======================================================================")
                print(f"{Fore.CYAN}                       PORTABLE EXECUTABLE (PE) ANALYSIS               ")
                print(f"{Fore.CYAN}======================================================================")
                print(f"{Fore.GREEN}[+] Machine Architecture: {Fore.WHITE}{pe_details['arch']}")
                print(f"{Fore.GREEN}[+] Compile Date/Time   : {Fore.WHITE}{pe_details['compile_time']}")
                print(f"{Fore.GREEN}[+] Number of Sections  : {Fore.WHITE}{pe_details['num_sections']}")
                
                # Sections
                print(f"\n{Fore.BLUE}--- Section Headers ---")
                print(f"{'Name':<10}{'VirtAddr':<12}{'VirtSize':<12}{'RawSize':<12}{'Entropy':<10}{'Characteristics'}")
                print("-" * 75)
                for sect in pe_details['sections']:
                    name_color = Fore.YELLOW if sect['is_suspicious_name'] else Fore.WHITE
                    entropy_color = Fore.WHITE
                    if sect['entropy'] > 7.0:
                        entropy_color = Fore.RED
                    elif sect['entropy'] > 6.0:
                        entropy_color = Fore.YELLOW
                    print(f"{name_color}{sect['name']:<10}{Fore.WHITE}{sect['virt_addr']:<12}{sect['virt_size']:<12}{sect['raw_size']:<12}{entropy_color}{sect['entropy']:<10.4f}{Fore.WHITE}{sect['characteristics']}")
                
                if pe_details['packed_warning']:
                    print(f"\n{Fore.RED}[!] WARNING: Binary shows indicators of packing or encryption (high section entropy or packed section names like UPX). Strings and imports might be obfuscated.")
                
                # Imports
                print(f"\n{Fore.BLUE}--- Imported DLLs and APIs ---")
                imports_by_dll = pe_details['imports_by_dll']
                if imports_by_dll:
                    for dll_name, imps in imports_by_dll.items():
                        print(f"\n  {Fore.GREEN}DLL: {Fore.WHITE}{dll_name}")
                        suspicious_dll_imports = [imp for imp in imps if imp['is_suspicious']]
                        
                        for imp in imps:
                            if imp['is_suspicious']:
                                print(f"    - {Fore.RED}{imp['func']:<30} {Fore.YELLOW}<- SUSPICIOUS ({imp['desc']})")
                            elif show_all_imports:
                                print(f"    - {Fore.WHITE}{imp['func']}")
                        
                        if not show_all_imports and not suspicious_dll_imports:
                            print(f"    {Fore.LIGHTBLACK_EX}(Use --show-all-imports to see non-suspicious imports)")
                else:
                    print(f"  {Fore.YELLOW}No directory entry imports found (static imports might be obfuscated or packed).")
                
                # Exports
                if pe_details['exports']:
                    print(f"\n{Fore.BLUE}--- Exported Functions ---")
                    for exp in pe_details['exports']:
                        print(f"  - {Fore.GREEN}{exp['name']:<30} {Fore.WHITE}at Offset {exp['address']}")
                
                # Summary
                if pe_details['suspicious_imports']:
                    print(f"\n{Fore.YELLOW}[!] Summary: Found {len(pe_details['suspicious_imports'])} suspicious API calls out of {pe_details['total_imports']} total imports.")

    # Strings
    strings_list = results['strings']
    total_strings = len(strings_list)
    if show_strings or dump_strings_path:
        print(f"\n{Fore.CYAN}======================================================================")
        print(f"{Fore.CYAN}                          EXTRACTED STRINGS                           ")
        print(f"{Fore.CYAN}======================================================================")
        print(f"{Fore.GREEN}[+] Found {total_strings} strings")
        
        if dump_strings_path:
            try:
                with open(dump_strings_path, 'w', encoding='utf-8') as out_f:
                    for s_item in strings_list:
                        out_f.write(f"Offset: 0x{s_item['offset']:X} [{s_item['type']}] -> {s_item['string']}\n")
                print(f"{Fore.GREEN}[+] All strings successfully dumped to: {Fore.WHITE}{os.path.abspath(dump_strings_path)}")
            except Exception as e:
                print(f"{Fore.RED}[!] Error writing strings to file: {e}")
                
        if show_strings:
            preview_limit = 100
            print(f"\n{Fore.BLUE}--- Showing first {min(preview_limit, total_strings)} strings ---")
            for idx, s_item in enumerate(strings_list):
                if idx >= preview_limit:
                    print(f"{Fore.LIGHTBLACK_EX}... (truncated {total_strings - preview_limit} remaining strings. Use --dump-strings to export all) ...")
                    break
                print(f"  {Fore.YELLOW}0x{s_item['offset']:08X} {Fore.GREEN}[{s_item['type']}] {Fore.WHITE}{s_item['string']}")


# Flask Web App Routes Configuration
if FLASK_AVAILABLE:
    app = Flask(__name__)
    
    @app.route("/")
    def home():
        return render_template("index.html")
        
    @app.route("/analyze", methods=["POST"])
    def api_analyze():
        if "file" not in request.files:
            return jsonify({"error": "No file uploaded"}), 400
            
        f = request.files["file"]
        if f.filename == "":
            return jsonify({"error": "No file selected"}), 400
            
        # Create temp folder inside workspace
        temp_dir = os.path.join(os.getcwd(), "temp_uploads")
        if not os.path.exists(temp_dir):
            os.makedirs(temp_dir)
            
        safe_filename = secure_filename(f.filename)
        if not safe_filename:
            safe_filename = "uploaded_file.bin"
            
        temp_path = os.path.join(temp_dir, safe_filename)
        try:
            f.save(temp_path)
            results = perform_analysis(temp_path)
            results["file_path"] = safe_filename
            return jsonify(results)
        except Exception as e:
            return jsonify({"error": f"Failed to analyze file: {e}"}), 500
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass


def center_window(window, width, height):
    """Centers the Tkinter window on the screen."""
    screen_width = window.winfo_screenwidth()
    screen_height = window.winfo_screenheight()
    x = (screen_width // 2) - (width // 2)
    y = (screen_height // 2) - (height // 2)
    window.geometry(f"{width}x{height}+{x}+{y}")


if GUI_AVAILABLE:
    class AnalyzerGUI(customtkinter.CTk):
        def __init__(self):
            super().__init__()
            self.title("Static Malware Analyzer (Desktop)")
            self.geometry("1100x750")
            center_window(self, 1100, 750)
            
            # Set appearance
            customtkinter.set_appearance_mode("dark")
            customtkinter.set_default_color_theme("blue")
            
            self.analysis_results = None
            self.build_ui()
            
        def build_ui(self):
            self.grid_rowconfigure(3, weight=1)
            self.grid_columnconfigure(0, weight=1)
            
            # Header Frame
            header_frame = customtkinter.CTkFrame(self, corner_radius=0, fg_color="transparent")
            header_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=(15, 10))
            
            title_label = customtkinter.CTkLabel(
                header_frame, 
                text="🛡️ Static Malware Analyzer", 
                font=("Segoe UI", 20, "bold")
            )
            title_label.pack(anchor="w")
            
            subtitle_label = customtkinter.CTkLabel(
                header_frame, 
                text="Automated Static Analysis & Threat Indicator Detector (Desktop Version)", 
                font=("Segoe UI", 11), 
                text_color="#888888"
            )
            subtitle_label.pack(anchor="w")
            
            # File Selector Frame
            selector_frame = customtkinter.CTkFrame(self)
            selector_frame.grid(row=1, column=0, sticky="ew", padx=20, pady=10)
            
            self.file_path_entry = customtkinter.CTkEntry(
                selector_frame, 
                placeholder_text="Select a file to analyze...", 
                font=("Segoe UI", 12),
                width=650
            )
            self.file_path_entry.pack(side="left", padx=(15, 10), pady=15, fill="x", expand=True)
            
            browse_btn = customtkinter.CTkButton(
                selector_frame, 
                text="Browse", 
                font=("Segoe UI", 12, "bold"),
                width=100,
                command=self.browse_file
            )
            browse_btn.pack(side="left", padx=5, pady=15)
            
            self.analyze_btn = customtkinter.CTkButton(
                selector_frame, 
                text="Analyze", 
                font=("Segoe UI", 12, "bold"),
                fg_color="#2E7D32", 
                hover_color="#1B5E20",
                width=120,
                command=self.run_analysis
            )
            self.analyze_btn.pack(side="left", padx=(5, 15), pady=15)
            
            # Status & Progress Frame
            status_frame = customtkinter.CTkFrame(self, fg_color="transparent")
            status_frame.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 10))
            
            self.status_label = customtkinter.CTkLabel(
                status_frame, 
                text="Ready. Select a file to begin.", 
                font=("Segoe UI", 12, "bold"),
                text_color="#888888"
            )
            self.status_label.pack(side="left", anchor="w")
            
            self.progress_bar = customtkinter.CTkProgressBar(status_frame, width=200)
            self.progress_bar.pack(side="right", padx=(10, 0), pady=5)
            self.progress_bar.set(0)
            self.progress_bar.pack_forget()
            
            # Tab View
            self.tab_view = customtkinter.CTkTabview(self)
            self.tab_view.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 20))
            
            self.tab_view.add("Overview")
            self.tab_view.add("PE Sections")
            self.tab_view.add("PE Imports")
            self.tab_view.add("PE Exports")
            self.tab_view.add("Extracted Strings")
            
            # Build tabs
            self.build_overview_tab()
            self.build_sections_tab()
            self.build_imports_tab()
            self.build_exports_tab()
            self.build_strings_tab()
            
        def build_overview_tab(self):
            tab = self.tab_view.tab("Overview")
            tab.grid_columnconfigure((0, 1), weight=1)
            tab.grid_rowconfigure((0, 1), weight=1)
            
            # Left Side: File Metadata
            meta_frame = customtkinter.CTkFrame(tab)
            meta_frame.grid(row=0, column=0, rowspan=2, sticky="nsew", padx=10, pady=10)
            meta_frame.grid_columnconfigure(1, weight=1)
            
            meta_title = customtkinter.CTkLabel(
                meta_frame, 
                text="📁 File Metadata", 
                font=("Segoe UI", 14, "bold"),
                text_color="#1F6AA5"
            )
            meta_title.grid(row=0, column=0, columnspan=2, sticky="w", padx=15, pady=15)
            
            fields = [
                ("File Path:", "path"),
                ("File Size:", "size"),
                ("Detected Type:", "type"),
                ("MIME Type:", "mime"),
                ("MD5 Hash:", "md5"),
                ("SHA-1 Hash:", "sha1"),
                ("SHA-256 Hash:", "sha256")
            ]
            
            self.meta_labels = {}
            row_idx = 1
            for label_text, key in fields:
                lbl = customtkinter.CTkLabel(meta_frame, text=label_text, font=("Segoe UI", 11, "bold"), anchor="w")
                lbl.grid(row=row_idx, column=0, sticky="w", padx=(15, 10), pady=6)
                
                if key in ["md5", "sha1", "sha256"]:
                    val_frame = customtkinter.CTkFrame(meta_frame, fg_color="transparent")
                    val_frame.grid(row=row_idx, column=1, sticky="ew", padx=(0, 15), pady=4)
                    val_frame.columnconfigure(0, weight=1)
                    
                    entry = customtkinter.CTkEntry(val_frame, font=("Consolas", 10), height=24, state="disabled")
                    entry.grid(row=0, column=0, sticky="ew")
                    
                    btn = customtkinter.CTkButton(
                        val_frame, 
                        text="Copy", 
                        width=45, 
                        height=24, 
                        font=("Segoe UI", 10),
                        state="disabled",
                        command=lambda e=entry, k=key: self.copy_hash(e, k)
                    )
                    btn.grid(row=0, column=1, padx=(5, 0))
                    self.meta_labels[key] = (entry, btn)
                elif key == "path":
                    entry = customtkinter.CTkEntry(meta_frame, font=("Segoe UI", 11), height=24, state="disabled")
                    entry.grid(row=row_idx, column=1, sticky="ew", padx=(0, 15), pady=4)
                    self.meta_labels[key] = entry
                else:
                    lbl_val = customtkinter.CTkLabel(meta_frame, text="N/A", font=("Segoe UI", 11), anchor="w")
                    lbl_val.grid(row=row_idx, column=1, sticky="w", padx=(0, 15), pady=6)
                    self.meta_labels[key] = lbl_val
                    
                row_idx += 1
                
            # Right Side Upper: Entropy Frame
            entropy_frame = customtkinter.CTkFrame(tab)
            entropy_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
            entropy_frame.grid_columnconfigure(0, weight=1)
            
            ent_title = customtkinter.CTkLabel(
                entropy_frame, 
                text="📊 Shannon Entropy", 
                font=("Segoe UI", 14, "bold"),
                text_color="#1F6AA5"
            )
            ent_title.grid(row=0, column=0, sticky="w", padx=15, pady=15)
            
            self.entropy_val_label = customtkinter.CTkLabel(
                entropy_frame, 
                text="0.000000", 
                font=("Segoe UI", 36, "bold")
            )
            self.entropy_val_label.grid(row=1, column=0, padx=15, pady=(5, 5))
            
            self.entropy_bar = customtkinter.CTkProgressBar(entropy_frame, height=12)
            self.entropy_bar.grid(row=2, column=0, sticky="ew", padx=25, pady=10)
            self.entropy_bar.set(0)
            
            self.entropy_desc_label = customtkinter.CTkLabel(
                entropy_frame, 
                text="No file analyzed", 
                font=("Segoe UI", 11, "italic"),
                text_color="#888888"
            )
            self.entropy_desc_label.grid(row=3, column=0, padx=15, pady=(0, 15))
            
            # Right Side Lower: Warnings & Threat Indicator Box
            self.warning_frame = customtkinter.CTkFrame(tab, fg_color="transparent")
            self.warning_frame.grid(row=1, column=1, sticky="nsew", padx=10, pady=10)
            self.warning_frame.grid_columnconfigure(0, weight=1)
            self.warning_frame.grid_rowconfigure(0, weight=1)
            
            self.warning_textbox = customtkinter.CTkTextbox(
                self.warning_frame, 
                font=("Segoe UI", 11),
                fg_color="#332222", 
                border_color="#993333",
                border_width=1,
                activate_scrollbars=False
            )
            self.warning_textbox.grid(row=0, column=0, sticky="nsew")
            self.warning_textbox.insert("1.0", "⚠️ WARNING INDICATORS\n\nNo file analyzed.")
            self.warning_textbox.configure(state="disabled")
            
        def build_sections_tab(self):
            tab = self.tab_view.tab("PE Sections")
            tab.grid_columnconfigure(0, weight=1)
            tab.grid_rowconfigure(0, weight=1)
            
            self.sections_textbox = customtkinter.CTkTextbox(
                tab, 
                font=("Consolas", 11),
                wrap="none"
            )
            self.sections_textbox.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
            self.sections_textbox.insert("1.0", "PE Sections will be displayed here after analysis.")
            self.sections_textbox.configure(state="disabled")
            
            self.sections_textbox.tag_config("header", foreground="#1F6AA5")
            self.sections_textbox.tag_config("suspicious", foreground="#FF4C4C")
            self.sections_textbox.tag_config("warning", foreground="#FF9F40")
            self.sections_textbox.tag_config("normal", foreground="#FFFFFF")
            
        def build_imports_tab(self):
            tab = self.tab_view.tab("PE Imports")
            tab.grid_columnconfigure(0, weight=1)
            tab.grid_rowconfigure(1, weight=1)
            
            filter_frame = customtkinter.CTkFrame(tab, fg_color="transparent")
            filter_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 0))
            
            self.imports_search_entry = customtkinter.CTkEntry(
                filter_frame, 
                placeholder_text="Search imports (e.g. VirtualAlloc)...",
                font=("Segoe UI", 12),
                height=28
            )
            self.imports_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
            self.imports_search_entry.bind("<KeyRelease>", self.update_imports)
            
            self.imports_susp_checkbox = customtkinter.CTkCheckBox(
                filter_frame, 
                text="Show Suspicious Only", 
                font=("Segoe UI", 11, "bold"),
                command=self.update_imports
            )
            self.imports_susp_checkbox.pack(side="right")
            self.imports_susp_checkbox.select()
            
            self.imports_textbox = customtkinter.CTkTextbox(
                tab, 
                font=("Consolas", 11),
                wrap="none"
            )
            self.imports_textbox.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
            self.imports_textbox.insert("1.0", "PE Imports will be displayed here after analysis.")
            self.imports_textbox.configure(state="disabled")
            
            self.imports_textbox.tag_config("dll_header", foreground="#1F6AA5")
            self.imports_textbox.tag_config("suspicious", foreground="#FF4C4C")
            self.imports_textbox.tag_config("suspicious_desc", foreground="#FF9F40")
            self.imports_textbox.tag_config("normal", foreground="#FFFFFF")
            self.imports_textbox.tag_config("warning", foreground="#FF9F40")

        def build_exports_tab(self):
            tab = self.tab_view.tab("PE Exports")
            tab.grid_columnconfigure(0, weight=1)
            tab.grid_rowconfigure(1, weight=1)
            
            filter_frame = customtkinter.CTkFrame(tab, fg_color="transparent")
            filter_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 0))
            
            self.exports_search_entry = customtkinter.CTkEntry(
                filter_frame, 
                placeholder_text="Search exports...",
                font=("Segoe UI", 12),
                height=28
            )
            self.exports_search_entry.pack(side="left", fill="x", expand=True)
            self.exports_search_entry.bind("<KeyRelease>", self.update_exports)
            
            self.exports_textbox = customtkinter.CTkTextbox(
                tab, 
                font=("Consolas", 11),
                wrap="none"
            )
            self.exports_textbox.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
            self.exports_textbox.insert("1.0", "PE Exports will be displayed here after analysis.")
            self.exports_textbox.configure(state="disabled")
            
            self.exports_textbox.tag_config("normal", foreground="#FFFFFF")
            self.exports_textbox.tag_config("warning", foreground="#FF9F40")
            self.exports_textbox.tag_config("header", foreground="#1F6AA5")

        def build_strings_tab(self):
            tab = self.tab_view.tab("Extracted Strings")
            tab.grid_columnconfigure(0, weight=1)
            tab.grid_rowconfigure(1, weight=1)
            
            filter_frame = customtkinter.CTkFrame(tab, fg_color="transparent")
            filter_frame.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 0))
            
            self.strings_search_entry = customtkinter.CTkEntry(
                filter_frame, 
                placeholder_text="Search strings...",
                font=("Segoe UI", 12),
                height=28
            )
            self.strings_search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
            self.strings_search_entry.bind("<KeyRelease>", self.update_strings)
            
            self.strings_count_label = customtkinter.CTkLabel(
                filter_frame, 
                text="Matches: 0", 
                font=("Segoe UI", 11, "italic"),
                text_color="#888888"
            )
            self.strings_count_label.pack(side="right")
            
            self.strings_textbox = customtkinter.CTkTextbox(
                tab, 
                font=("Consolas", 11),
                wrap="none"
            )
            self.strings_textbox.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
            self.strings_textbox.insert("1.0", "Extracted strings will be displayed here after analysis.")
            self.strings_textbox.configure(state="disabled")
            
            self.strings_textbox.tag_config("offset", foreground="#1F6AA5")
            self.strings_textbox.tag_config("normal", foreground="#FFFFFF")
            self.strings_textbox.tag_config("warning", foreground="#FF9F40")

        def copy_hash(self, entry_widget, key):
            text = entry_widget.get()
            if text:
                self.clipboard_clear()
                self.clipboard_append(text)
                
                if key in self.meta_labels:
                    _, btn = self.meta_labels[key]
                    btn.configure(text="Copied!")
                    self.after(1500, lambda b=btn: b.configure(text="Copy"))

        def browse_file(self):
            file_path = filedialog.askopenfilename(
                title="Select File for Static Analysis",
                filetypes=[("All Files", "*.*")]
            )
            if file_path:
                self.file_path_entry.delete(0, "end")
                self.file_path_entry.insert(0, file_path)

        def run_analysis(self):
            file_path = self.file_path_entry.get().strip()
            # Strip surrounding single/double quotes
            if file_path.startswith(('"', "'")) and file_path.endswith(('"', "'")):
                file_path = file_path[1:-1]
                
            if not file_path:
                self.status_label.configure(text="❌ Error: Please specify a file path.", text_color="#FF4C4C")
                return
                
            if not os.path.exists(file_path):
                self.status_label.configure(text="❌ Error: File not found.", text_color="#FF4C4C")
                return
                
            if not os.path.isfile(file_path):
                self.status_label.configure(text="❌ Error: Not a regular file.", text_color="#FF4C4C")
                return
                
            # Disable controls
            self.analyze_btn.configure(state="disabled")
            self.file_path_entry.configure(state="disabled")
            
            self.status_label.configure(text="⚙️ Analyzing file, please wait...", text_color="#1F6AA5")
            self.progress_bar.pack(side="right", padx=(10, 0), pady=5)
            self.progress_bar.configure(mode="indeterminate")
            self.progress_bar.start()
            
            def worker():
                try:
                    results = perform_analysis(file_path)
                    self.after(0, lambda: self.on_analysis_success(results))
                except Exception as e:
                    self.after(0, lambda: self.on_analysis_error(str(e)))
                    
            threading.Thread(target=worker, daemon=True).start()

        def on_analysis_error(self, err_msg):
            self.analyze_btn.configure(state="normal")
            self.file_path_entry.configure(state="normal")
            self.progress_bar.stop()
            self.progress_bar.pack_forget()
            self.status_label.configure(text=f"❌ Error during analysis: {err_msg}", text_color="#FF4C4C")

        def on_analysis_success(self, results):
            self.analyze_btn.configure(state="normal")
            self.file_path_entry.configure(state="normal")
            self.progress_bar.stop()
            self.progress_bar.pack_forget()
            
            if "error" in results:
                self.status_label.configure(text=f"❌ Error: {results['error']}", text_color="#FF4C4C")
                return
                
            self.analysis_results = results
            self.status_label.configure(
                text=f"✅ Analysis completed: {os.path.basename(results['file_path'])}", 
                text_color="#2E7D32"
            )
            
            # Update path entry
            self.meta_labels["path"].configure(state="normal")
            self.meta_labels["path"].delete(0, "end")
            self.meta_labels["path"].insert(0, results["file_path"])
            self.meta_labels["path"].configure(state="disabled")
            
            # Sizes and MIME types
            self.meta_labels["size"].configure(text=f"{format_bytes(results['file_size'])} ({results['file_size']} bytes)")
            self.meta_labels["type"].configure(text=results["magic_desc"])
            self.meta_labels["mime"].configure(text=results["mime_type"])
            
            # Hashes
            for k in ["md5", "sha1", "sha256"]:
                entry, btn = self.meta_labels[k]
                entry.configure(state="normal")
                entry.delete(0, "end")
                entry.insert(0, results["hashes"][k])
                entry.configure(state="disabled")
                btn.configure(state="normal")
                
            # Entropy Info
            entropy = results["entropy"]
            self.entropy_val_label.configure(text=f"{entropy:.6f}")
            self.entropy_bar.set(entropy / 8.0)
            
            entropy_desc = ""
            entropy_color = "#FFFFFF"
            bar_color = "#1F6AA5"
            
            if entropy > 7.2:
                entropy_color = "#FF4C4C"
                bar_color = "#FF4C4C"
                entropy_desc = "Extremely high - likely encrypted, packed, or contains large compressed assets."
            elif entropy > 6.0:
                entropy_color = "#FF9F40"
                bar_color = "#FF9F40"
                entropy_desc = "Moderately high - possible compression or packing."
            else:
                entropy_color = "#2E7D32"
                bar_color = "#2E7D32"
                entropy_desc = "Normal/Low entropy - likely plain code or standard text."
                
            self.entropy_val_label.configure(text_color=entropy_color)
            self.entropy_desc_label.configure(text=entropy_desc, text_color=entropy_color)
            self.entropy_bar.configure(progress_color=bar_color)
            
            # Warning Indicators
            self.warning_textbox.configure(state="normal")
            self.warning_textbox.delete("1.0", "end")
            
            warning_messages = []
            if entropy > 7.2:
                warning_messages.append("⚠️ Extremely high file entropy detected. High probability of encryption or packing.")
            elif entropy > 6.0:
                warning_messages.append("⚠️ Moderately high file entropy detected. May contain compressed resources or code packing.")
                
            if results["is_pe_magic"]:
                pe = results["pe_details"]
                if pe:
                    if pe.get("error"):
                        warning_messages.append(f"❌ PE Analysis Error: {pe['error']}")
                    elif pe.get("packed_warning"):
                        warning_messages.append("⚠️ PE Section warning: Section headers (UPX/packed names or high entropy) indicate potential packer/protector presence.")
                        
                    susp_count = len(pe.get("suspicious_imports", []))
                    if susp_count > 0:
                        warning_messages.append(f"⚠️ Suspicious Imports: Found {susp_count} suspicious API calls that are commonly used by malware.")
                else:
                    warning_messages.append("⚠️ File begins with MZ header but PE format parser failed (corrupt file or not standard PE).")
            else:
                warning_messages.append("ℹ️ File is not a Portable Executable (PE) binary.")
                
            if not warning_messages:
                self.warning_textbox.insert("1.0", "✅ No threat indicators or warnings detected.")
                self.warning_textbox.configure(fg_color="#223322", border_color="#2E7D32")
            else:
                self.warning_textbox.insert("1.0", "\n\n".join(warning_messages))
                if any(w.startswith("⚠️") or w.startswith("❌") for w in warning_messages):
                    if any(w.startswith("❌") or "Extremely high file entropy" in w for w in warning_messages):
                        self.warning_textbox.configure(fg_color="#332222", border_color="#FF4C4C")
                    else:
                        self.warning_textbox.configure(fg_color="#332A22", border_color="#FF9F40")
                else:
                    self.warning_textbox.configure(fg_color="#222A33", border_color="#1F6AA5")
                    
            self.warning_textbox.configure(state="disabled")
            
            # Populate Tabs
            self.display_sections()
            self.update_imports()
            self.update_exports()
            self.update_strings()

        def display_sections(self):
            self.sections_textbox.configure(state="normal")
            self.sections_textbox.delete("1.0", "end")
            
            pe = self.analysis_results.get("pe_details")
            if not pe or not pe.get("sections"):
                self.sections_textbox.insert("1.0", "Not a Portable Executable (PE) file or no section headers found.\n", "warning")
                self.sections_textbox.configure(state="disabled")
                return
                
            header = f"{'Name':<10}{'VirtAddr':<12}{'VirtSize':<12}{'RawSize':<12}{'Entropy':<10}{'Characteristics'}\n"
            separator = "-" * 75 + "\n"
            self.sections_textbox.insert("end", header, "header")
            self.sections_textbox.insert("end", separator, "normal")
            
            for sect in pe["sections"]:
                line = f"{sect['name']:<10}{sect['virt_addr']:<12}{sect['virt_size']:<12}{sect['raw_size']:<12}{sect['entropy']:<10.4f}{sect['characteristics']}\n"
                if sect['is_suspicious_name'] or sect['is_high_entropy']:
                    tag = "suspicious"
                elif sect['is_medium_entropy']:
                    tag = "warning"
                else:
                    tag = "normal"
                self.sections_textbox.insert("end", line, tag)
                
            self.sections_textbox.configure(state="disabled")

        def update_imports(self, *args):
            if not self.analysis_results:
                return
                
            pe = self.analysis_results.get("pe_details")
            search_query = self.imports_search_entry.get().lower()
            suspicious_only = self.imports_susp_checkbox.get()
            
            self.imports_textbox.configure(state="normal")
            self.imports_textbox.delete("1.0", "end")
            
            if not pe or not pe.get("imports_by_dll"):
                self.imports_textbox.insert("1.0", "No imports found or not a PE file.\n", "warning")
                self.imports_textbox.configure(state="disabled")
                return
                
            imports_by_dll = pe["imports_by_dll"]
            any_matches = False
            
            for dll_name, imps in imports_by_dll.items():
                matching_imps = []
                for imp in imps:
                    func_name = imp["func"]
                    is_susp = imp["is_suspicious"]
                    
                    if suspicious_only and not is_susp:
                        continue
                    if search_query and (search_query not in dll_name.lower() and search_query not in func_name.lower()):
                        continue
                        
                    matching_imps.append(imp)
                    
                if matching_imps:
                    any_matches = True
                    self.imports_textbox.insert("end", f"DLL: {dll_name}\n", "dll_header")
                    for imp in matching_imps:
                        func_name = imp["func"]
                        if imp["is_suspicious"]:
                            self.imports_textbox.insert("end", f"  - {func_name:<30} ", "suspicious")
                            self.imports_textbox.insert("end", f"<- SUSPICIOUS ({imp['desc']})\n", "suspicious_desc")
                        else:
                            self.imports_textbox.insert("end", f"  - {func_name}\n", "normal")
                    self.imports_textbox.insert("end", "\n")
                    
            if not any_matches:
                self.imports_textbox.insert("1.0", "No imports match the search parameters.\n", "warning")
                
            self.imports_textbox.configure(state="disabled")

        def update_exports(self, *args):
            if not self.analysis_results:
                return
                
            pe = self.analysis_results.get("pe_details")
            search_query = self.exports_search_entry.get().lower()
            
            self.exports_textbox.configure(state="normal")
            self.exports_textbox.delete("1.0", "end")
            
            if not pe or not pe.get("exports"):
                self.exports_textbox.insert("1.0", "No exports found or not a PE file.\n", "warning")
                self.exports_textbox.configure(state="disabled")
                return
                
            exports = pe["exports"]
            matching_exports = []
            for exp in exports:
                if search_query and search_query not in exp["name"].lower():
                    continue
                matching_exports.append(exp)
                
            if not matching_exports:
                self.exports_textbox.insert("1.0", "No exports match the search query.\n", "warning")
                self.exports_textbox.configure(state="disabled")
                return
                
            header = f"{'Exported Function':<40} {'Offset Address':<20}\n"
            separator = "-" * 60 + "\n"
            self.exports_textbox.insert("end", header, "header")
            self.exports_textbox.insert("end", separator, "normal")
            
            for exp in matching_exports:
                self.exports_textbox.insert("end", f"  - {exp['name']:<38} {exp['address']}\n", "normal")
                
            self.exports_textbox.configure(state="disabled")

        def update_strings(self, *args):
            if not self.analysis_results:
                return
                
            strings_list = self.analysis_results.get("strings", [])
            search_query = self.strings_search_entry.get().lower()
            
            self.strings_textbox.configure(state="normal")
            self.strings_textbox.delete("1.0", "end")
            
            matches = []
            for s_item in strings_list:
                if search_query and search_query not in s_item["string"].lower():
                    continue
                matches.append(s_item)
                
            self.strings_count_label.configure(
                text=f"Showing {min(1000, len(matches))} of {len(matches)} matches (Total: {len(strings_list)})"
            )
            
            for s_item in matches[:1000]:
                offset_str = f"0x{s_item['offset']:08X}"
                enc_str = f"[{s_item['type']}]"
                self.strings_textbox.insert("end", f"{offset_str} {enc_str:<10} ", "offset")
                self.strings_textbox.insert("end", f"{s_item['string']}\n", "normal")
                
            if len(matches) > 1000:
                self.strings_textbox.insert(
                    "end", 
                    f"\n... Truncated {len(matches) - 1000} strings. Use search query to narrow results ...\n", 
                    "warning"
                )
                
            self.strings_textbox.configure(state="disabled")


def run_interactive_cli(args):
    """Fallback interactive prompt when GUI/Web is disabled or unavailable."""
    try:
        print(f"{Fore.CYAN}No file path specified.")
        file_path = input("Please enter the path of the file to analyze: ").strip()
        if file_path.startswith(('"', "'")) and file_path.endswith(('"', "'")):
            file_path = file_path[1:-1]
    except (KeyboardInterrupt, EOFError):
        print("\nAnalysis cancelled.")
        sys.exit(0)

    if not file_path:
        print(f"{Fore.RED}[!] Error: No file path provided.")
        sys.exit(1)

    if not os.path.exists(file_path):
        print(f"{Fore.RED}[!] Error: File not found at '{file_path}'")
        sys.exit(1)

    if not os.path.isfile(file_path):
        print(f"{Fore.RED}[!] Error: '{file_path}' is not a regular file")
        sys.exit(1)
        
    results = perform_analysis(file_path, min_len=args.min_len)
    print_analysis_results(
        results, 
        show_all_imports=args.show_all_imports, 
        show_strings=args.strings, 
        dump_strings_path=args.dump_strings, 
        no_pe=args.no_pe
    )


def main():
    parser = argparse.ArgumentParser(
        description="Automated Static Analysis Tool - Analyzes file details, entropy, strings, and Windows PE headers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example Usage:\n"
               "  python static_analyzer.py -f suspicious.exe\n"
               "  python static_analyzer.py -f malware.dll -s --min-len 6\n"
               "  python static_analyzer.py -f sample.bin -s --dump-strings strings.txt\n"
    )
    
    parser.add_argument("-f", "--file", required=False, help="Path to the file to analyze")
    parser.add_argument("-s", "--strings", action="store_true", help="Extract and print readable strings")
    parser.add_argument("--min-len", type=int, default=4, help="Minimum string length for extraction (default: 4)")
    parser.add_argument("--dump-strings", help="Path to dump ALL extracted strings to a text file")
    parser.add_argument("--show-all-imports", action="store_true", help="Print all imported functions, not just suspicious ones")
    parser.add_argument("--no-pe", action="store_true", help="Skip Windows Portable Executable (PE) analysis")
    parser.add_argument("--no-color", action="store_true", help="Disable color in output")
    
    # Mode selection flags
    parser.add_argument("-c", "--cli", action="store_true", help="Launch in CLI mode explicitly")
    parser.add_argument("-d", "--desktop", action="store_true", help="Launch in Desktop GUI mode explicitly")
    parser.add_argument("-w", "--web", action="store_true", help="Launch in Web GUI mode explicitly")
    
    # Web configurations
    parser.add_argument("--host", default="127.0.0.1", help="Web server host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="Web server port (default: 5000)")
    
    args = parser.parse_args()

    # Handle disabling colors in console output
    if args.no_color:
        global Fore, Back, Style
        class EmptyColor:
            def __getattr__(self, name):
                return ""
        Fore = Back = Style = EmptyColor()

    # Determine selected mode
    selected_mode = None
    if args.cli:
        selected_mode = "cli"
    elif args.desktop:
        selected_mode = "desktop"
    elif args.web:
        selected_mode = "web"
    elif args.file:
        selected_mode = "cli"
    else:
        # Default auto-detect order: Desktop GUI -> Web GUI -> CLI
        if GUI_AVAILABLE:
            selected_mode = "desktop"
        elif FLASK_AVAILABLE:
            selected_mode = "web"
        else:
            selected_mode = "cli"

    # Execution routing
    if selected_mode == "desktop":
        if not GUI_AVAILABLE:
            print("[!] Error: 'customtkinter' or 'tkinter' library not found. Falling back to Web GUI mode.")
            selected_mode = "web"
        else:
            try:
                gui_app = AnalyzerGUI()
                if args.file:
                    gui_app.file_path_entry.insert(0, args.file)
                    gui_app.run_analysis()
                gui_app.mainloop()
            except Exception as e:
                print(f"[!] Error initializing Desktop GUI: {e}. Falling back to Web GUI mode.")
                selected_mode = "web"

    if selected_mode == "web":
        if not FLASK_AVAILABLE:
            print("[!] Error: 'flask' library not found. Falling back to CLI mode.")
            selected_mode = "cli"
        else:
            # Launch in Web GUI mode
            def open_browser():
                webbrowser.open(f"http://{args.host}:{args.port}/")
                
            threading.Timer(1.0, open_browser).start()
            
            print(f"{Fore.GREEN}[+] Starting Web GUI on http://{args.host}:{args.port}/ ...")
            print(f"{Fore.CYAN}[i] Press Ctrl+C in this terminal to stop the server.")
            
            # Disable Flask banner logging to keep console clean
            import logging
            log = logging.getLogger('werkzeug')
            log.setLevel(logging.ERROR)
            
            app.run(host=args.host, port=args.port, debug=False)

    if selected_mode == "cli":
        if args.file:
            results = perform_analysis(args.file, min_len=args.min_len)
            print_analysis_results(
                results, 
                show_all_imports=args.show_all_imports, 
                show_strings=args.strings, 
                dump_strings_path=args.dump_strings, 
                no_pe=args.no_pe
            )
        else:
            run_interactive_cli(args)


if __name__ == "__main__":
    main()
