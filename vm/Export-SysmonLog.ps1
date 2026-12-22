# Offline Windows EVTX to a bounded Sysmon XML input for /behavior/.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Output,
    [guid]$ProcessGuid,
    [ValidateRange(1, 1000)][int]$Limit = 400
)
$ErrorActionPreference = 'Stop'
$source = Get-Item -LiteralPath $Path
if ($source.Extension -ne '.evtx' -or $source.PSIsContainer) { throw 'Expected a local EVTX file' }
$filter = "*[System[Provider[@Name='Microsoft-Windows-Sysmon']]]"
if ($PSBoundParameters.ContainsKey('ProcessGuid')) {
    # Include the source of process access/thread events and direct child creation.
    $id = $ProcessGuid.ToString('B')
    $filter += " and *[EventData[Data[@Name='ProcessGuid']='$id' or Data[@Name='SourceProcessGuid']='$id' or Data[@Name='SourceProcessGUID']='$id' or Data[@Name='ParentProcessGuid']='$id']]"
}
$query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
    $source.FullName, [System.Diagnostics.Eventing.Reader.PathType]::FilePath, $filter)
$reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
$xml = [Text.StringBuilder]::new('<Events>')
$encoding = [Text.UTF8Encoding]::new($false)
$bytes = 17
$count = 0
$truncated = $false
try {
    while ($null -ne ($record = $reader.ReadEvent())) {
        try { $eventXml = $record.ToXml() } finally { $record.Dispose() }
        $bytes += $encoding.GetByteCount($eventXml)
        if ($count -eq $Limit -or $bytes -gt 4MB) {
            $truncated = $true
            break
        }
        [void]$xml.Append($eventXml)
        $count++
    }
} finally { $reader.Dispose() }
if (!$count) { throw 'No matching Sysmon events fit the input limit' }
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
$stream = [IO.File]::Open($destination, 'CreateNew', 'Write', 'None')
try {
    $body = $encoding.GetBytes($xml.Append('</Events>').ToString())
    $stream.Write($body, 0, $body.Length)
} finally { $stream.Dispose() }
if ($truncated) { Write-Warning 'Partial export. Narrow the process filter or increase the event limit.' }
[pscustomobject]@{Events=$count; Truncated=$truncated; Bytes=$body.Length}
