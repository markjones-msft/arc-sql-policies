
Configuration NoOrphanedSqlUsers
{
    param(
        [Parameter()]
        [string] $ServerInstance = 'localhost',

        # Optional: exclude specific databases (names)
        [Parameter()]
        [string[]] $ExcludedDatabases = @(),

        # Optional: exclude specific principals (users) by name
        [Parameter()]
        [string[]] $ExcludedUsers = @()
    )

    # IMPORTANT: Use PSDscResources to avoid PSDesiredStateConfiguration packaging dependency
    Import-DscResource -ModuleName PSDscResources

    Node 'localhost'
    {
        Script NoOrphanedSqlUsersAudit
        {
            GetScript = {
                # Guest Configuration only needs a valid hashtable back
                return @{
                    Result = 'Audit'
                }
            }

            TestScript = {
                try {
                    $instance = $using:ServerInstance
                    $excludedDbs = $using:ExcludedDatabases
                    $excludedUsers = $using:ExcludedUsers

                    Add-Type -AssemblyName System.Data

                    $connStr = "Server=$instance;Integrated Security=True;TrustServerCertificate=True;Connection Timeout=15;"
                    $cn = New-Object System.Data.SqlClient.SqlConnection $connStr
                    $cn.Open()

                    # Get online user databases (exclude system DBs)
                    $cmd = $cn.CreateCommand()
                    $cmd.CommandText = @"
SELECT name
FROM sys.databases
WHERE database_id > 4
  AND state_desc = 'ONLINE'
"@
                    $r = $cmd.ExecuteReader()
                    $dbs = @()
                    while ($r.Read()) { $dbs += $r.GetString(0) }
                    $r.Close()

                    # Apply DB exclusion list (if any)
                    if ($excludedDbs -and $excludedDbs.Count -gt 0) {
                        $dbs = $dbs | Where-Object { $excludedDbs -notcontains $_ }
                    }

                    $orphans = New-Object System.Collections.Generic.List[object]

                    foreach ($db in $dbs) {

                        # Orphaned users = DB principal (sid) not matching any server principal (sid)
                        # Exclude contained users (authentication_type = 2)
                        # Exclude common built-ins
                        $cmd = $cn.CreateCommand()
                        $cmd.CommandText = @"
USE [$db];

SELECT
    DB_NAME() AS [database_name],
    dp.[name] AS [user_name],
    dp.[type_desc] AS [user_type]
FROM sys.database_principals dp
LEFT JOIN sys.server_principals sp
    ON dp.[sid] = sp.[sid]
WHERE dp.[type] IN ('S','U','G')
  AND dp.[authentication_type] <> 2
  AND dp.[name] NOT IN ('dbo','guest','INFORMATION_SCHEMA','sys')
  AND dp.[name] NOT LIKE '##%'
  AND sp.[sid] IS NULL;
"@

                        $da = New-Object System.Data.SqlClient.SqlDataAdapter $cmd
                        $dt = New-Object System.Data.DataTable
                        [void]$da.Fill($dt)

                        foreach ($row in $dt.Rows) {
                            $u = [string]$row.user_name

                            # Apply user exclusion list (if any)
                            if ($excludedUsers -and $excludedUsers.Count -gt 0) {
                                if ($excludedUsers -contains $u) { continue }
                            }

                            $orphans.Add([pscustomobject]@{
                                Database = [string]$row.database_name
                                User     = $u
                                Type     = [string]$row.user_type
                            }) | Out-Null
                        }
                    }

                    $cn.Close()

                    if ($orphans.Count -eq 0) {
                        Write-Output "Compliant: no orphaned users found."
                        return $true
                    }
                    else {
                        # Emit details so Policy compliance details show *why* it failed
                        $json = $orphans | ConvertTo-Json -Compress
                        Write-Output ("NonCompliant: orphaned users found: " + $json)
                        return $false
                    }
                }
                catch {
                    # Fail closed: treat errors as non-compliant
                    Write-Output ("NonCompliant: error during audit: " + $_.Exception.Message)
                    return $false
                }
            }

            SetScript = {
                # Audit-only: do not remediate orphaned users automatically.
                # (If you later want remediation, do it as a separate, explicitly approved policy/package.)
                Write-Output "AuditOnly: no changes applied."
            }
        }
    }
}
