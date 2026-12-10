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
Short version: Visual Studio 2022, x64, link wevtapi.lib,
run as Administrator.

## What I learned
Where OS store log data and how to capture that data with the help of C++ programming.
How OS maintain log data of different events.
How to extract data from xml
How API help programming language to connect wi operating system.
How to store our code output directly in file.
