# Windows-Log-Analyzer
C++ project to read Windows Security events using the Windows Event Log API (in development)
# Windows Security Log Analyzer (C++)

**Status:** In development

## Overview
A C++ project that reads Windows Security event records using the
Windows Event Log API display output on terminal and also save the output. I am building it to learn how security events
can be queried and displayed.

## What currently works (tested on my own Windows 11 machine)
This code capture live security log. Reads up to the newest 1000 matching events from the local Security log:
4624 successful logon
4625 failed logon
4634 logoff
4648 explicit credentials used
4672 special privileges assigned
4688 process creation
4720 account created
4722 account enabled
4725 account disabled
4726 account deleted
4740 account locked out


## Planned features (not implemented yet)
- Process and port information (later)
- Simple user interface

## Windows Event IDs I am studying
4624, 4625, 4634, 4648, 4672, 4688, 4720, 4726, 4740

## APIs used
EvtQuery, EvtNext, EvtRender, EvtClose, EVT_HANDLE, GetLastError()

## How to build and run
See [README.txt](README.txt) for detailed instructions.
Short version: 
1. Open the project in Visual Studio 2022
2. Set platform to x64
3. Link against wevtapi.lib (Project, Properties, Linker, Input)
4. Build the solution
5. Run as Administrator (needed to read the Security log)

## What I learned
Where OS store log data and how to capture that data with the help of C++ programming.
How OS maintain log data of different events.
How to extract data from xml.
How API help programming language to connect wi operating system.
How to use EvtQuery(), EvtNext(), EvtRender(), and EvtClose().
How to generate security reports using C++.How to store our code output directly in file.
## Sample output

Tested on my own Windows 11 machine (personal details hidden).

![Output 1](explicit_credentals.png)
*Caption: .Event ID 4648 (A logon was attempted using explicit credentials) retrieved from the Windows Security log on my own Windows 11 machine. Personal details are hidden.*

![Output 2](successful_logon.png)
*Caption: Event ID 4624 (Successful Logon) retrieved from the Windows Security log on my own Windows 11 machine. Personal details are hidden*

![Output 3](special_previliges_assigns.png)
*Caption: Event ID 4672 (Special privileges assigned to a new logon) retrieved from the Windows Security log on my own Windows 11 machine. Personal details are hidden.*

## Project Description
A C++-based Windows security tool that collects, analyses and reports
security events from the Windows Security Event Log using the Windows
Event Log API.

## Project Purpose
To develop practical Windows security monitoring skills and understand
how SOC analysts collect and investigate security events.

## Key Features
- Reads Windows Security Event Logs
- Analyses selected security Event IDs
- Reviews successful and failed login attempts
- Extracts usernames, timestamps and event information
- Counts failed login attempts by username
- Identifies accounts with more than five failed login attempts for
  further investigation
- Generates a security report in a text file

## Technologies Used
- C++
- Windows API
- Windows Event Log API
- XML parsing
- VS Code
- MSYS2 UCRT64 / GCC

## Windows APIs Used
- `EvtQuery()` - searches security events
- `EvtNext()` - retrieves events
- `EvtRender()` - converts event data into XML
- `EvtClose()` - releases event handles

## How It Works
1. The program queries the Windows Security log with `EvtQuery()`.
2. It retrieves events one by one with `EvtNext()`.
3. Each event is converted to XML with `EvtRender()`.
4. The XML is parsed to extract the Event ID, timestamp and username.
5. Failed logon attempts (Event ID 4625) are counted for each username.
6. Accounts with more than five failed attempts are marked for
   further investigation.
7. Event handles are released with `EvtClose()` and a report is
   written to a text file.

## Requirements
- Windows 10 or 11
- MSYS2 with the UCRT64 environment and GCC
- Administrator rights (needed to read the Security log)

## How to Build and Run
1. Open the MSYS2 UCRT64 terminal.
2. Go to the project folder.
3. Compile:
   ```
   type this cmd in terminal:
  g++ -std=c++17 main.cpp -o analyzer.exe -lwevtapi
  than type:
  .\analyzer.exe
   ```
4. Run the program as Administrator:
   ```
   [ for example: ./analyzer.exe]
   ```
5. The report is saved as `[your report file name].txt`.

## Limitations
- Reads events from the local machine only
- Works on a limited set of Event IDs
- The threshold of more than five failed attempts is a simple review
  rule, not proof of brute force attack

## Future Work
- Process and port information as a separate module
- Simple graphical user interface

## Learning Outcomes
Through this project I gained practical experience in C++, Windows APIs,
Windows Security Event Logs, XML parsing, file handling and basic
security monitoring.

## Author
Junaid Bilal Abbasi
BS Cybersecurity, University of Haripur
GitHub: https://github.com/junaidbilal-infosec
Portfolio: https://junaidbilal-infosec.github.io
