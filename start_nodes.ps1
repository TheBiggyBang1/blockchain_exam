# Starts the 5 nodes of the grades DApp, each in its own window (close a window = stop that node).
# Usage:  powershell -ExecutionPolicy Bypass -File start_nodes.ps1 -FullName "Your Full Name"
param(
    [Parameter(Mandatory = $true)][string]$FullName,     # one actor must bear your full name
    [string]$OtherStudent = "Sami",
    [string]$Teacher = "Eng. Teacher",
    [switch]$NoBrowser
)
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$nodes = @(
    @{ Port = 5000; Role = "teacher";   Name = $Teacher },
    @{ Port = 5001; Role = "student";   Name = $FullName },
    @{ Port = 5002; Role = "student";   Name = $OtherStudent },
    @{ Port = 5003; Role = "registrar"; Name = "Registrar" },
    @{ Port = 5004; Role = "dean";      Name = "Dean" }
)
foreach ($n in $nodes) {
    $title = "$($n.Role) - $($n.Name) - port $($n.Port)"
    $cmd = "`$host.UI.RawUI.WindowTitle = '$title'; python app.py --port $($n.Port) --role $($n.Role) --name '$($n.Name)'"
    Start-Process powershell -WorkingDirectory $here -ArgumentList "-NoExit", "-Command", $cmd
    Start-Sleep -Milliseconds 400
}
if (-not $NoBrowser) {
    Start-Sleep -Seconds 3
    foreach ($n in $nodes) { Start-Process "http://127.0.0.1:$($n.Port)" }
}
