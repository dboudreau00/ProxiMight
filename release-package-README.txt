ProxiMight @VERSION@ for Windows x64
================================

ProxiMight sends the connections of the programs you choose through the SOCKS or
HTTP proxies you choose. Rules decide per program, host and port: proxy, direct
or block. A kill switch can block everything that is not one of your proxies for as
long as ProxiMight runs, so that nothing goes direct when a proxy fails.

It is not a VPN and adds no encryption of its own. No outside party has audited it.


START
-----

Unpack the zip into a folder of its own and run proximight.exe. There is nothing
to install. It starts in simulation: the rules, chains and kill switch work on
made-up connections, and your real traffic is not touched.


REAL TRAFFIC
------------

[with]
Switch from Simulation to Real traffic. ProxiMight offers to restart as
administrator, which the driver needs.

The driver is WinDivert 2.2.2 from another project (LGPLv3 or GPLv2). Its files are
here unchanged: WinDivert.dll, WinDivert64.sys and WinDivert-LICENSE.txt. Its source
is on the page this download came from. If your security software has removed them,
get-windivert.ps1 fetches them again.
[/with]
[without]
ProxiMight needs WinDivert 2.2.2, a signed network driver from another project
(LGPLv3 or GPLv2). It is not in this zip. To fetch it, open PowerShell in this
folder and run:

    powershell -ExecutionPolicy Bypass -File .\get-windivert.ps1

The script downloads the official release from GitHub, checks it against fixed
SHA-256 values and puts three files beside proximight.exe:

    WinDivert.dll   WinDivert64.sys   WinDivert-LICENSE.txt

Then start proximight.exe and switch from Simulation to Real traffic. It offers to
restart as administrator, which the driver needs.

You can also copy the first two files here by hand from the x64 folder of
WinDivert-2.2.2-A.zip:

    https://github.com/basil00/WinDivert/releases/tag/v2.2.2
[/without]

ProxiMight runs elevated with these files, so keep the folder where other users
of the PC cannot write.

Security software may warn about WinDivert, because malware has used it too.
Guide: https://github.com/dboudreau00/ProxiMight/blob/main/docs/SETUP-WINDIVERT.md


REMOVE
------

Close ProxiMight and delete this folder. If Windows says WinDivert64.sys is in
use, stop the driver first, from an elevated prompt:

    sc.exe stop WinDivert

Your settings are in %APPDATA%\ProxiMight. Delete that folder too if you do not
want to keep them.


COMMAND LINE
------------

    --panel=<name>       open a page: dashboard, proxies, rules, chains, vpn,
                         connections, checker, lockdown, settings
    --autostart          start at once
    --backend=platform   real traffic (needs the driver files and Administrator)
    --backend=simulation simulation
    --add-app=<file>     open the new rule dialog for a program or shortcut
    --test-conn=a,h,p    ask the rules about program a, host h, port p
    --dump-events=<csv>  write the connection log to a file on exit
    --import-vpn=<file>  import an .ovpn or WireGuard .conf file
    --trace=<host>       start a network path scan
    --theme=<name>       dark or light
    --size=<w>x<h>       window size
    --scale=<n>          display scale
    --shot=<file.bmp>    save a picture of the window after two seconds and quit
    --log=<level>        trace, debug, info, warn, error or off


FILES
-----

    proximight.exe       the program
    get-windivert.ps1    fetches the driver
[with]
    WinDivert.dll        the driver's library
    WinDivert64.sys      the driver
    WinDivert-LICENSE.txt  LGPL 3 or GPL 2, for these two files
[/with]
    LICENSE.txt          MIT, for ProxiMight itself
    THIRD-PARTY.txt      licences of the software inside proximight.exe
    SHA256SUMS.txt       checksums of these files

Source, changes and known limits: https://github.com/dboudreau00/ProxiMight
