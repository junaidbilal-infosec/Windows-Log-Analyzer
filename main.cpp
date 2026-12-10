#define _WIN32_WINNT 0x0601

#include <Windows.h>
#include <winevt.h>

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <iomanip>

#pragma comment(lib, "wevtapi.lib")

using namespace std;

const DWORD MAX_EVENTS_TO_READ = 1000;

// Decode the XML entities commonly returned by the Windows Event Log API.
wstring decodeXml(const wstring& value)
{
    wstring result = value;
    const pair<wstring, wstring> replacements[] = {
        {L"&amp;", L"&"}, {L"&lt;", L"<"}, {L"&gt;", L">"},
        {L"&quot;", L"\""}, {L"&apos;", L"'"}
    };

    for (const auto& item : replacements)
    {
        size_t position = 0;
        while ((position = result.find(item.first, position)) != wstring::npos)
        {
            result.replace(position, item.first.length(), item.second);
            position += item.second.length();
        }
    }
    return result;
}

// Extract an attribute from an XML opening tag.
// Example: attributeValue(xml, L"<TimeCreated", L"SystemTime")
wstring attributeValue(const wstring& xml, const wstring& tag, const wstring& attribute)
{
    size_t tagPosition = xml.find(tag);
    if (tagPosition == wstring::npos)
        return L"";

    size_t tagEnd = xml.find(L'>', tagPosition);
    if (tagEnd == wstring::npos)
        return L"";

    wstring openingTag = xml.substr(tagPosition, tagEnd - tagPosition + 1);
    wstring search = attribute + L"=";
    size_t attributePosition = openingTag.find(search);

    if (attributePosition == wstring::npos)
        return L"";

    size_t valueStart = attributePosition + search.length();
    if (valueStart >= openingTag.length())
        return L"";

    wchar_t quote = openingTag[valueStart];
    if (quote != L'"' && quote != L'\'')
        return L"";

    size_t valueEnd = openingTag.find(quote, valueStart + 1);
    if (valueEnd == wstring::npos)
        return L"";

    return decodeXml(openingTag.substr(valueStart + 1, valueEnd - valueStart - 1));
}

// Extract a named EventData field, for example Data Name="TargetUserName".
wstring dataValue(const wstring& xml, const wstring& fieldName)
{
    size_t position = 0;

    while ((position = xml.find(L"<Data", position)) != wstring::npos)
    {
        size_t tagEnd = xml.find(L'>', position);
        if (tagEnd == wstring::npos)
            return L"";

        wstring openingTag = xml.substr(position, tagEnd - position + 1);
        wstring name = attributeValue(openingTag, L"<Data", L"Name");

        if (name == fieldName)
        {
            size_t valueStart = tagEnd + 1;
            size_t valueEnd = xml.find(L"</Data>", valueStart);

            if (valueEnd == wstring::npos)
                return L"";

            return decodeXml(xml.substr(valueStart, valueEnd - valueStart));
        }

        position = tagEnd + 1;
    }

    return L"";
}

wstring eventIdFromXml(const wstring& xml)
{
    size_t start = xml.find(L"<EventID");
    if (start == wstring::npos)
        return L"";

    start = xml.find(L'>', start);
    if (start == wstring::npos)
        return L"";

    ++start;
    size_t end = xml.find(L"</EventID>", start);
    if (end == wstring::npos)
        return L"";

    return xml.substr(start, end - start);
}

wstring timeFromXml(const wstring& xml)
{
    return attributeValue(xml, L"<TimeCreated", L"SystemTime");
}

wstring firstAvailable(const wstring& first, const wstring& second)
{
    return first.empty() ? second : first;
}

wstring eventName(const wstring& id)
{
    if (id == L"4624") return L"Successful logon";
    if (id == L"4625") return L"Failed logon";
    if (id == L"4634") return L"Logoff";
    if (id == L"4648") return L"Explicit credentials used";
    if (id == L"4672") return L"Special privileges assigned";
    if (id == L"4688") return L"New process created";
    if (id == L"4720") return L"User account created";
    if (id == L"4722") return L"User account enabled";
    if (id == L"4725") return L"User account disabled";
    if (id == L"4726") return L"User account deleted";
    if (id == L"4740") return L"User account locked out";
    return L"Other event";
}

wstring display(const wstring& value)
{
    return value.empty() ? L"(not present in this event)" : value;
}

void printEvent(wostream& out, const wstring& id, const wstring& time,
                const wstring& xml)
{
    out << L"\n============================================================\n";
    out << L"Event ID : " << id << L" - " << eventName(id) << L"\n";
    out << L"Time (UTC): " << display(time) << L"\n";

    if (id == L"4624")
    {
        out << L"Account       : " << display(firstAvailable(dataValue(xml, L"TargetUserName"), dataValue(xml, L"SubjectUserName"))) << L"\n";
        out << L"Domain        : " << display(dataValue(xml, L"TargetDomainName")) << L"\n";
        out << L"Logon type    : " << display(dataValue(xml, L"LogonType")) << L"\n";
        out << L"Source IP     : " << display(dataValue(xml, L"IpAddress")) << L"\n";
        out << L"Workstation   : " << display(dataValue(xml, L"WorkstationName")) << L"\n";
        out << L"Logon ID      : " << display(dataValue(xml, L"TargetLogonId")) << L"\n";
    }
    else if (id == L"4625")
    {
        out << L"Account       : " << display(dataValue(xml, L"TargetUserName")) << L"\n";
        out << L"Domain        : " << display(dataValue(xml, L"TargetDomainName")) << L"\n";
        out << L"Logon type    : " << display(dataValue(xml, L"LogonType")) << L"\n";
        out << L"Source IP     : " << display(dataValue(xml, L"IpAddress")) << L"\n";
        out << L"Workstation   : " << display(dataValue(xml, L"WorkstationName")) << L"\n";
        out << L"Failure reason: " << display(dataValue(xml, L"FailureReason")) << L"\n";
        out << L"Status        : " << display(dataValue(xml, L"Status")) << L"\n";
        out << L"SubStatus     : " << display(dataValue(xml, L"SubStatus")) << L"\n";
    }
    else if (id == L"4634")
    {
        out << L"Account       : " << display(dataValue(xml, L"TargetUserName")) << L"\n";
        out << L"Logon ID      : " << display(dataValue(xml, L"TargetLogonId")) << L"\n";
    }
    else if (id == L"4648")
    {
        out << L"Actor account : " << display(dataValue(xml, L"SubjectUserName")) << L"\n";
        out << L"Target account: " << display(dataValue(xml, L"TargetUserName")) << L"\n";
        out << L"Process       : " << display(dataValue(xml, L"ProcessName")) << L"\n";
        out << L"Target server : " << display(dataValue(xml, L"TargetServerName")) << L"\n";
    }
    else if (id == L"4672")
    {
        out << L"Account       : " << display(dataValue(xml, L"SubjectUserName")) << L"\n";
        out << L"Privileges    : " << display(dataValue(xml, L"PrivilegeList")) << L"\n";
        out << L"Logon ID      : " << display(dataValue(xml, L"SubjectLogonId")) << L"\n";
    }
    else if (id == L"4688")
    {
        out << L"Creator       : " << display(dataValue(xml, L"SubjectUserName")) << L"\n";
        out << L"New process   : " << display(dataValue(xml, L"NewProcessName")) << L"\n";
        out << L"New process ID: " << display(dataValue(xml, L"NewProcessId")) << L"\n";
        out << L"Parent process: " << display(dataValue(xml, L"ParentProcessName")) << L"\n";
        out << L"Command line  : " << display(dataValue(xml, L"CommandLine")) << L"\n";
    }
    else if (id == L"4720" || id == L"4722" || id == L"4725" || id == L"4726")
    {
        out << L"Actor account : " << display(dataValue(xml, L"SubjectUserName")) << L"\n";
        out << L"Target account: " << display(dataValue(xml, L"TargetUserName")) << L"\n";
    }
    else if (id == L"4740")
    {
        out << L"Target account: " << display(dataValue(xml, L"TargetUserName")) << L"\n";
        out << L"Caller computer: " << display(dataValue(xml, L"CallerComputerName")) << L"\n";
    }
}

bool renderEventXml(EVT_HANDLE event, wstring& xml)
{
    DWORD bufferUsed = 0;
    DWORD propertyCount = 0;

    // First call asks Windows how large the XML buffer must be.
    if (EvtRender(NULL, event, EvtRenderEventXml, 0, NULL,
                  &bufferUsed, &propertyCount))
        return false;

    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return false;

    vector<wchar_t> buffer(bufferUsed / sizeof(wchar_t) + 1, L'\0');

    if (!EvtRender(NULL, event, EvtRenderEventXml,
                   bufferUsed, buffer.data(), &bufferUsed, &propertyCount))
        return false;

    xml.assign(buffer.data());
    return true;
}

int main()
{
    wcout << L"========== WINDOWS SECURITY LOG ANALYZER ==========\n";
    wcout << L"Source: This PC's Windows Security event log\n\n";

    // Query selected Security event IDs, newest first.
    const wchar_t* query =
        L"*[System[("
        L"EventID=4624 or EventID=4625 or EventID=4634 or "
        L"EventID=4648 or EventID=4672 or EventID=4688 or "
        L"EventID=4720 or EventID=4722 or EventID=4725 or "
        L"EventID=4726 or EventID=4740"
        L")]]";

    EVT_HANDLE results = EvtQuery(
        NULL,
        L"Security",
        query,
        EvtQueryChannelPath | EvtQueryReverseDirection
    );

    if (results == NULL)
    {
        DWORD error = GetLastError();
        wcerr << L"ERROR: Windows could not open the Security event log.\n";
        wcerr << L"Windows error code: " << error << L"\n\n";

        if (error == ERROR_ACCESS_DENIED)
            wcerr << L"Try closing the program and running Visual Studio as Administrator.\n";
        else
            wcerr << L"Check that the Windows Security event log is available.\n";

        wcerr << L"No report was generated.\n";
        return 1;
    }

    wofstream report(L"security_report.txt");
    bool reportAvailable = report.is_open();

    if (!reportAvailable)
        wcout << L"WARNING: Could not create security_report.txt. Console output will continue.\n";

    const wstring heading = L"========== WINDOWS SECURITY LOG ANALYZER ==========\n";
    wcout << heading;
    if (reportAvailable)
        report << heading;

    map<wstring, int> eventCounts;
    map<wstring, int> failedUsers;
    DWORD totalRead = 0;
    DWORD failedLogins = 0;

    while (totalRead < MAX_EVENTS_TO_READ)
    {
        EVT_HANDLE events[10] = {};
        DWORD returned = 0;

        if (!EvtNext(results, 10, events, 1000, 0, &returned))
        {
            DWORD error = GetLastError();
            if (error != ERROR_NO_MORE_ITEMS)
                wcerr << L"EvtNext warning. Windows error: " << error << L"\n";
            break;
        }

        for (DWORD i = 0; i < returned; ++i)
        {
            wstring xml;

            if (renderEventXml(events[i], xml))
            {
                wstring id = eventIdFromXml(xml);
                wstring time = timeFromXml(xml);

                if (!id.empty())
                {
                    ++totalRead;
                    ++eventCounts[id];

                    if (id == L"4625")
                    {
                        ++failedLogins;
                        wstring user = dataValue(xml, L"TargetUserName");
                        if (user.empty())
                            user = L"(unknown account)";
                        ++failedUsers[user];
                    }

                    printEvent(wcout, id, time, xml);
                    if (reportAvailable)
                        printEvent(report, id, time, xml);
                }
            }

            EvtClose(events[i]);

            if (totalRead >= MAX_EVENTS_TO_READ)
            {
                // Close any remaining handles in this batch.
                for (DWORD j = i + 1; j < returned; ++j)
                    EvtClose(events[j]);
                break;
            }
        }

        if (totalRead >= MAX_EVENTS_TO_READ)
            break;
    }

    wcout << L"\n\n================ SUMMARY ================\n";
    wcout << L"Events analyzed: " << totalRead << L"\n";
    wcout << L"Failed logins  : " << failedLogins << L"\n";

    if (reportAvailable)
    {
        report << L"\n\n================ SUMMARY ================\n";
        report << L"Events analyzed: " << totalRead << L"\n";
        report << L"Failed logins  : " << failedLogins << L"\n";
    }

    wcout << L"\nEvent counts:\n";
    if (reportAvailable)
        report << L"\nEvent counts:\n";

    for (const auto& item : eventCounts)
    {
        wcout << L"Event ID " << item.first << L": " << item.second << L"\n";
        if (reportAvailable)
            report << L"Event ID " << item.first << L": " << item.second << L"\n";
    }

    wcout << L"\nFailed-login analysis by account:\n";
    if (reportAvailable)
        report << L"\nFailed-login analysis by account:\n";

    if (failedUsers.empty())
    {
        wcout << L"No failed logins found in the events read.\n";
        if (reportAvailable)
            report << L"No failed logins found in the events read.\n";
    }

    for (const auto& item : failedUsers)
    {
        wstring threat = item.second > 5 ? L"HIGH - investigate" : L"LOW / OBSERVE";

        wcout << L"Account: " << item.first
              << L" | Attempts in scanned events: " << item.second
              << L" | Level: " << threat << L"\n";

        if (reportAvailable)
        {
            report << L"Account: " << item.first
                   << L" | Attempts in scanned events: " << item.second
                   << L" | Level: " << threat << L"\n";
        }
    }

    if (totalRead == MAX_EVENTS_TO_READ)
        wcout << L"\nNote: Scan limit reached. Only the newest 1000 matching events were analyzed.\n";

    wcout << L"\nAnalysis complete.\n";
    if (reportAvailable)
    {
        report << L"\nAnalysis complete.\n";
        report.close();
        wcout << L"Report saved to security_report.txt in the program's working directory.\n";
    }

    EvtClose(results);
    return 0;
}
