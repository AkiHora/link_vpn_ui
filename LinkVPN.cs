using System;
using System.Diagnostics;
using System.IO;

static class LinkVPN
{
	static int Main()
	{
		string dir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
		string pathFile = Path.Combine(dir, "LinkVPN.path");
		string script = Path.Combine(dir, "vpn_panel.py");
		if (!File.Exists(pathFile) || !File.Exists(script))
			return 1;
		string py = File.ReadAllText(pathFile).Trim();
		if (!File.Exists(py))
			return 1;
		Process.Start(new ProcessStartInfo
		{
			FileName = py,
			Arguments = "\"" + script + "\"",
			WorkingDirectory = dir,
			UseShellExecute = false,
			CreateNoWindow = true,
		});
		return 0;
	}
}
