# Real traffic with WinDivert

Without a driver ProxiMight runs in simulation and does not touch your traffic. To
see and redirect real connections it needs **WinDivert 2.2.2**, a signed network
driver from [another project](https://github.com/basil00/WinDivert). You need Windows
10 or 11 x64 and Administrator rights.

## 1. Get the driver files

The download whose name ends in `with-driver` has them. Unpack it and go on with step 2.

For the one without, in PowerShell, in the folder with `proximight.exe`:

```powershell
powershell -ExecutionPolicy Bypass -File .\get-windivert.ps1
```

The script downloads the official release from GitHub, compares it with fixed
SHA-256 values, and copies three files into the folder. It needs no Administrator
and starts nothing. With a source checkout, name the folder of the program:

```powershell
tools/get-windivert.ps1 -Destination build\windows-release\bin
```

**No internet on that PC?** Download
[WinDivert-2.2.2-A.zip](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
elsewhere and pass it with `-ZipPath`.

**By hand:** copy `WinDivert.dll` and `WinDivert64.sys` from the `x64` folder of
that zip to the folder with `proximight.exe`. ProxiMight refuses other versions.
Check them with `Get-FileHash`:

| File | SHA-256 |
|---|---|
| `WinDivert-2.2.2-A.zip` | `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15` |
| `WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

`WinDivert64.sys` is digitally signed. `WinDivert.dll` is not, so the hash is the
only check for it.

Keep the folder where only administrators can write, for example below
`C:\Program Files`, if other people use the PC. ProxiMight loads these files with
Administrator rights.

## 2. Try it on one program

1. Add your proxy and test it on the **Proxy checker** page.
2. Add a rule for `curl.exe` with the action **Proxy**. Leave the default rule on
   **Direct**.
3. On the **Lockdown** page choose **Off** for this first try. With **Only through
   proxies** everything else is cut off as soon as you start.
4. Switch from **Simulation** to **Real traffic**. ProxiMight offers to restart as
   administrator if it has to.
5. Press **Start engine** and run:

   ```powershell
   curl.exe https://api.ipify.org
   ```

   It must print the address of your **proxy**. (This asks a public service. Any
   server of your own that shows the caller's address will do.) Your own address
   means the connection went direct: look at which rule matched on the
   **Connections** page.

Then widen the rules, and turn the kill switch on.

**Stop** or closing the window ends interception at once, and so does ending the
process: driver handles and kill switch filters do not outlive it. In the lab the
network was back 16 ms after the process was killed.

## When it does not work

| What you see | What it means |
|---|---|
| WinDivert.dll and WinDivert64.sys are not in the program folder. | Both have to be beside the `proximight.exe` you started. The text names the file if only one is missing. |
| *file* is not the file from the official WinDivert 2.2.2 release. | Another version, or a changed file. Run the script again. |
| Real traffic needs administrator rights. | Press **Restart as administrator**, or start the program with *Run as administrator*. |
| Did not start: backend error | Windows or security software refused the driver, or another version of it is loaded. The reason is only in the log, `%APPDATA%\ProxiMight\logs\proximight.log`, in a line with `[backend:windivert]`. See below. |
| A name rule does not match | The program asks its own DNS server (DNS over HTTPS), or it looked the name up before you pressed Start. Use an address pattern, or turn DNS over HTTPS off in that program. |
| A connection is shown as failed | It did not get through the proxy. **Reason** in its details says why. Nothing went out unproxied. |

## Security software and Windows driver policy

**Antivirus.** WinDivert is an ordinary tool that malware has also used, so some
products warn about it, delete it, or block the download that has it. Compare the hashes
above, then decide whether to allow the folder. The download without the driver only has
ProxiMight. In the lab Microsoft Defender did not react, but it had no internet
there and signatures from 2020, so that says little about yours.

**Vulnerable driver blocklist.** Windows 11 refuses drivers on
[Microsoft's list](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules),
which is on by default. WinDivert 2.2.2 is not on the list that Windows itself
enforces: neither the name, the hash nor the signer of `WinDivert64.sys` is in the
policy file dated 10 November 2026 (checked on 30 December 2026). Earlier versions
of this page said it was. Two things are not verified: later updates of the list,
and the longer list that Microsoft offers as a separate download for companies.

**Memory integrity** (Core isolation). Not verified. It refuses drivers that break
its rules for kernel memory, and nobody here has tested WinDivert 2.2.2 with it
on. If Windows refuses the driver, Event
Viewer names it under *Applications and Services Logs, Microsoft, Windows,
CodeIntegrity, Operational*.

**Company PCs** can have a stricter policy (App Control, attack surface reduction
rules). Ask whoever manages the PC.

Do not turn a Windows protection off to make this work without knowing what you
give up. Test in a virtual machine instead.

## Remove the driver

Nothing is installed permanently. Windows loads the driver when ProxiMight starts
to intercept, as a service named `WinDivert`, and forgets it at the next reboot at
the latest.

1. Close ProxiMight.
2. Delete `WinDivert.dll`, `WinDivert64.sys` and `WinDivert-LICENSE.txt`.
3. If Windows says that `WinDivert64.sys` is in use, stop the driver from an
   elevated prompt and try again:

   ```powershell
   sc.exe stop WinDivert
   ```

Other programs use WinDivert too. If one is running, the service may be theirs.
