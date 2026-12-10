WINDOWS SECURITY LOG ANALYZER - REAL WINDOWS EVENT LOG VERSION
==============================================================

This version reads the Security channel directly from the Windows Event Log
service using the Windows Event Log API (wevtapi.h). It does not read file.txt.

FILES
-----
main.cpp       C++ source code
README.txt     Setup and usage guide

WHAT IT DOES
------------
Reads up to the newest 1000 matching events from the local Security log:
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

It displays event fields that are present in each event's XML and creates
security_report.txt in the program's working directory.

IMPORTANT REQUIREMENTS
----------------------
- Windows 10 or Windows 11.
- Visual Studio with the "Desktop development with C++" workload.
- Run the program with permission to read the Security event log. If access is
  denied, close Visual Studio and choose "Run as administrator".
- Some event fields may be blank/not present depending on Windows audit policy.
  For example, process command lines in event 4688 require the relevant audit
  policy to be enabled.
- This scans the newest 1000 matching events, not every historical event.
- Failed-login threat level is a simple count threshold (>5 in the scanned
  events). It is a learning indicator, not proof of compromise.
- Event times are displayed as UTC values from Windows XML.

BUILD IN VISUAL STUDIO
---------------------
1. Open Visual Studio.
2. Create a new "Console App" project using C++.
3. Replace the generated source code with the complete main.cpp in this folder.
4. Build -> Build Solution (or press Ctrl+Shift+B).
5. Run Visual Studio as Administrator if access to the Security log is denied.
6. Run without debugging (Ctrl+F5).
7. Read the console output and security_report.txt.

LINKER
------
The source includes:
    #pragma comment(lib, "wevtapi.lib")

Visual Studio automatically links the required Windows Event Log library.
No third-party library is required.

NOTES
-----
This is a local Windows program. It does not send logs anywhere.
The program uses EvtQuery to query the Security channel and EvtRender to obtain
each event as XML. It then extracts common named EventData fields.

If no matching events appear, check Event Viewer -> Windows Logs -> Security,
and confirm that the PC has generated the event IDs being queried.
Some events only appear when their corresponding Windows audit policy is enabled.
