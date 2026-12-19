' NetGuard Monitor - Launcher auto-start tersembunyi (tanpa jendela console).
' Dipanggil oleh Task Scheduler melalui Pasang_AutoStart.bat.
Dim fso, sh, dir
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
Set sh = CreateObject("WScript.Shell")
sh.Run "cmd /c cd /d """ & dir & """ && set NETGUARD_NO_BROWSER=1&& pythonw run.py", 0, False
