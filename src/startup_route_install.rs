use crate::{interactive_logon_time, program_files, runtime_payload, user_sid, RoutesConfig};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::{Component, Path, PathBuf, Prefix},
    process::{Command, Output, Stdio},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const DIRECTORY_NAME: &str = "CampusNetworkGuardianRoutes";
const EXECUTABLE_NAME: &str = "route-guardian.exe";
const CONFIG_NAME: &str = "routes.json";

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
$directoryAcl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$fileAcl = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
$trustedSids = @('S-1-5-18', 'S-1-5-32-544')
$stage = 'read-request'
$lock = $null
$madeDirectory = $false
$registrationAttempted = $false

function Assert-PlainPath([string]$path, [bool]$isDirectory) {
    $attributes = [IO.File]::GetAttributes($path)
    if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        (($attributes -band [IO.FileAttributes]::Directory) -ne 0) -ne $isDirectory) {
        throw 'Unexpected filesystem object'
    }
}

function Assert-SecureAncestors([string]$path) {
    $trustedOwners = $trustedSids + 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    # An ancestor's delete-child permission can defeat the descendant's DACL.
    # The default Windows volume ACL permits creating folders, which is safe here.
    $mutation = 0x500d0152 # GENERIC_ALL/WRITE, WRITE_DAC/OWNER, DELETE, DELETE_CHILD, WRITE_DATA/EA/ATTRIBUTES
    $directory = [IO.DirectoryInfo]::new($path)
    while ($null -ne $directory) {
        Assert-PlainPath $directory.FullName $true
        $flags = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $security = [IO.Directory]::GetAccessControl($directory.FullName, $flags)
        if ($trustedOwners -notcontains $security.GetOwner([Security.Principal.SecurityIdentifier]).Value) {
            throw 'Untrusted parent owner'
        }
        foreach ($rule in $security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
                ([int]$rule.FileSystemRights -band $mutation) -ne 0 -and
                $trustedOwners -notcontains $rule.IdentityReference.Value) {
                throw 'Untrusted parent permissions'
            }
        }
        $directory = $directory.Parent
    }
}

function Assert-ProtectedPath([string]$path, [bool]$isDirectory) {
    Assert-PlainPath $path $isDirectory
    $flags = [Security.AccessControl.AccessControlSections]'Owner, Group, Access'
    if ($isDirectory) {
        $security = [IO.Directory]::GetAccessControl($path, $flags)
        $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    } else {
        $security = [IO.File]::GetAccessControl($path, $flags)
        $inheritance = [Security.AccessControl.InheritanceFlags]::None
    }
    if ($security.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
        $security.GetGroup([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
        -not $security.AreAccessRulesProtected) {
        throw 'Incorrect protected path owner or DACL'
    }
    $rules = @($security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 2) { throw 'Incorrect protected path rules' }
    foreach ($sid in $trustedSids) {
        $matching = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
        if ($matching.Count -ne 1) { throw 'Incorrect protected path trustee' }
        $rule = $matching[0]
        if ($rule.IsInherited -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
            $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
            $rule.InheritanceFlags -ne $inheritance -or
            $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) {
            throw 'Incorrect protected path rights'
        }
    }
}

function New-ProtectedDirectory([string]$path) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($directoryAcl)
    [void][IO.Directory]::CreateDirectory($path, $security)
    Assert-ProtectedPath $path $true
}

function Open-ProtectedFile([string]$path, [IO.FileOptions]$options) {
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($fileAcl)
    return [IO.FileStream]::new($path, [IO.FileMode]::CreateNew,
        [Security.AccessControl.FileSystemRights]::FullControl,
        [IO.FileShare]::None, 65536, $options, $security)
}

function Assert-PayloadHash([string]$path, [string]$expected) {
    $file = [IO.File]::OpenRead($path)
    try {
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            $digest = [BitConverter]::ToString($sha256.ComputeHash($file)).Replace('-', '').ToLowerInvariant()
        } finally { $sha256.Dispose() }
    } finally { $file.Dispose() }
    if ($digest -cne $expected) { throw 'Incorrect route payload digest' }
}

function New-RouteDefinition($service, $request) {
    $definition = $service.NewTask(0)
    $definition.RegistrationInfo.Description = 'Campus Network Guardian - IPv4 routes for the enrolled interfaces only'
    $definition.Principal.UserId = $request.sid
    $definition.Principal.LogonType = 3
    $definition.Principal.RunLevel = 1
    $definition.Settings.Enabled = $false
    $definition.Settings.AllowDemandStart = $false
    $definition.Settings.StartWhenAvailable = $false
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $definition.Settings.ExecutionTimeLimit = 'PT0S'
    $definition.Settings.MultipleInstances = 2
    $trigger = $definition.Triggers.Create(9)
    $trigger.UserId = $request.sid
    $trigger.Delay = 'PT5S'
    $action = $definition.Actions.Create(0)
    $action.Path = $request.executable
    $action.Arguments = '--run'
    $action.WorkingDirectory = $request.user_directory
    return $definition
}

function Get-SeeableTask($folder, [string]$name) {
    try {
        return $folder.GetTask($name)
    } catch [IO.FileNotFoundException] {
        return $null
    } catch [Runtime.InteropServices.COMException] {
        if ($_.Exception.HResult -eq -2147024894) { return $null }
        throw
    }
}

function Assert-ProtectedTask($task) {
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($task.GetSecurityDescriptor(7))
    if ($descriptor.Owner.Value -ne 'S-1-5-32-544' -or
        $descriptor.Group.Value -ne 'S-1-5-32-544' -or
        ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
        $null -eq $descriptor.DiscretionaryAcl -or $descriptor.DiscretionaryAcl.Count -ne 2) {
        throw 'Incorrect scheduled task ownership or DACL'
    }
    $taskSids = @($descriptor.DiscretionaryAcl | ForEach-Object {
        if ($_ -isnot [Security.AccessControl.CommonAce] -or
            $_.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            $_.AceFlags -ne [Security.AccessControl.AceFlags]::None) {
            throw 'Incorrect scheduled task permissions'
        }
        $_.SecurityIdentifier.Value
    })
    if ($taskSids -notcontains $trustedSids[0] -or $taskSids -notcontains $trustedSids[1]) {
        throw 'Incorrect scheduled task trustee'
    }
}

function Remove-EnrollmentFiles($request) {
    [IO.File]::Delete($request.configuration)
    [IO.File]::Delete($request.executable)
    [IO.Directory]::Delete($request.user_directory, $false)
}

try {
    $request = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
    $stage = 'protected-directory'
    Assert-SecureAncestors $request.program_files
    if ($request.mode -eq 'install' -and -not [IO.Directory]::Exists($request.root)) {
        New-ProtectedDirectory $request.root
    }
    Assert-ProtectedPath $request.root $true
    if ($request.mode -eq 'validate') {
        Assert-ProtectedPath $request.user_directory $true
        Assert-ProtectedPath $request.executable $false
        Assert-ProtectedPath $request.configuration $false
        exit 0
    }

    $stage = 'transaction-lock'
    $lock = Open-ProtectedFile $request.lock ([IO.FileOptions]::DeleteOnClose)
    $stage = 'connect-scheduler'
    $schedulerType = [Type]::GetTypeFromCLSID([Guid]'0f87369f-a4e5-4cfc-bd3e-73e6154572dd', $true)
    $scheduler = [Activator]::CreateInstance($schedulerType)
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('')
    $stage = 'existing-task'
    $existing = Get-SeeableTask $folder $request.task
    if ($request.mode -eq 'uninstall') {
        $stage = 'verify-installation'
        Assert-ProtectedPath $request.user_directory $true
        Assert-ProtectedPath $request.executable $false
        Assert-ProtectedPath $request.configuration $false
        if ($null -ne $existing) {
            Assert-ProtectedTask $existing
            $actions = $existing.Definition.Actions
            if ($actions.Count -ne 1 -or $actions.Item(1).Path -ine $request.executable -or
                $actions.Item(1).Arguments -cne '--run') {
                throw 'Different task already exists'
            }
            $stage = 'remove-task'
            $existing.Enabled = $false
            if ($existing.GetInstances(0).Count -ne 0) {
                [Console]::Error.Write('task-running')
                exit 24
            }
            $folder.DeleteTask($request.task, 0)
        }
        $stage = 'remove-files'
        Remove-EnrollmentFiles $request
        exit 0
    }
    if ($request.mode -ne 'install') { throw 'Invalid operation' }
    if ($null -ne $existing -or [IO.Directory]::Exists($request.user_directory) -or
        [IO.File]::Exists($request.user_directory)) {
        [Console]::Error.Write('already-enrolled')
        exit 23
    }
    $stage = 'protected-user-directory'
    New-ProtectedDirectory $request.user_directory
    $madeDirectory = $true

    $stage = 'copy-executable'
    $source = [IO.File]::OpenRead($request.source)
    try {
        if ($source.Length -lt 1 -or $source.Length -gt 16777216) {
            throw 'Unexpected route payload size'
        }
        $file = Open-ProtectedFile $request.executable ([IO.FileOptions]::WriteThrough)
        try { $source.CopyTo($file); $file.Flush($true) } finally { $file.Dispose() }
    } finally { $source.Dispose() }
    Assert-ProtectedPath $request.executable $false
    $stage = 'verify-payload'
    Assert-PayloadHash $request.executable $request.digest

    $stage = 'copy-config'
    $file = Open-ProtectedFile $request.configuration ([IO.FileOptions]::WriteThrough)
    try {
        $writer = [IO.StreamWriter]::new($file, [Text.UTF8Encoding]::new($false))
        try { $writer.Write($request.config_text); $writer.Flush(); $file.Flush($true) }
        finally { $writer.Dispose() }
    } finally { $file.Dispose() }
    Assert-ProtectedPath $request.configuration $false

    $stage = 'define-task'
    $definition = New-RouteDefinition $scheduler $request
    # CREATE | DONT_ADD_PRINCIPAL_ACE | IGNORE_REGISTRATION_TRIGGERS.
    $flags = 2 -bor 16 -bor 32
    $stage = 'register-task'
    $registrationAttempted = $true
    $registered = $folder.RegisterTaskDefinition(
        $request.task, $definition, $flags, $request.sid, $null, 3, $fileAcl)
    $stage = 'verify-task-security'
    try {
        Assert-ProtectedTask $registered
        $actual = $registered.Definition
        if ($registered.Enabled -or $actual.Triggers.Count -ne 1 -or
            $actual.Triggers.Item(1).Type -ne 9 -or
            $actual.Actions.Count -ne 1 -or $actual.Actions.Item(1).Type -ne 0 -or
            $actual.Actions.Item(1).Path -ine $request.executable -or
            $actual.Actions.Item(1).Arguments -cne '--run' -or
            $actual.Settings.AllowDemandStart -or $actual.Settings.StartWhenAvailable) {
            throw 'Unexpected registered task definition'
        }
        # This task only has a logon trigger. Enabling arms a later sign-in.
        $stage = 'enable-next-logon'
        $registered.Enabled = $true
        if ($registered.State -ne 3 -or $registered.GetInstances(0).Count -ne 0) {
            throw 'Task not waiting for a future trigger'
        }
    } catch {
        # Keep the protected files if removal fails after registration.
        $registered.Enabled = $false
        $folder.DeleteTask($request.task, 0)
        $registrationAttempted = $false
        throw
    }
    exit 0
} catch {
    if ($madeDirectory -and -not $registrationAttempted) {
        try { Remove-EnrollmentFiles $request } catch {}
    }
    [Console]::Error.Write($stage)
    exit 1
} finally {
    if ($null -ne $lock) { $lock.Dispose() }
}
"#;

struct Layout {
    root: PathBuf,
    user_directory: PathBuf,
    executable: PathBuf,
    configuration: PathBuf,
    lock: PathBuf,
    task: String,
}

impl Layout {
    fn for_sid(program_files: &Path, sid: &str) -> io::Result<Self> {
        let local = matches!(
            program_files.components().next(),
            Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        ) && program_files.is_absolute();
        let valid_sid = sid.len() < 192
            && sid.strip_prefix("S-1-").is_some_and(|tail| {
                tail.contains('-')
                    && tail.split('-').all(|number| {
                        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
                    })
            });
        if !local || !valid_sid {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let root = program_files.join(DIRECTORY_NAME);
        let user_directory = root.join(sid);
        Ok(Self {
            executable: user_directory.join(EXECUTABLE_NAME),
            configuration: user_directory.join(CONFIG_NAME),
            lock: root.join(format!("{sid}.setup-lock")),
            user_directory,
            root,
            task: format!("CampusNetworkGuardian.Routes.{sid}"),
        })
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
}

fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(io::Error::other(
            "Could not resolve Windows system directory",
        ));
    }
    Ok(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

fn windows_powershell(script: &str, input: &[u8]) -> io::Result<Output> {
    let system = system_directory()?;
    let windows = system.parent().ok_or(io::ErrorKind::InvalidData)?;
    let powershell = system.join(r"WindowsPowerShell\v1.0");
    let mut child = Command::new(powershell.join("powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .current_dir(&system)
        .env_clear()
        .env("SystemRoot", windows)
        .env("windir", windows)
        .env("PATH", &system)
        .env("PSModulePath", powershell.join("Modules"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let sent = stdin.write_all(input);
    drop(stdin);
    let output = child.wait_with_output()?;
    if output.status.success() {
        sent?;
    }
    Ok(output)
}

fn run_script(request: &serde_json::Value) -> io::Result<()> {
    let output = windows_powershell(SCRIPT, &serde_json::to_vec(request)?)?;
    if output.status.success() {
        return Ok(());
    }
    let stage = std::str::from_utf8(&output.stderr).unwrap_or("").trim();
    let permitted = [
        "already-enrolled",
        "task-running",
        "read-request",
        "protected-directory",
        "transaction-lock",
        "connect-scheduler",
        "existing-task",
        "verify-installation",
        "remove-task",
        "remove-files",
        "protected-user-directory",
        "copy-executable",
        "verify-payload",
        "copy-config",
        "define-task",
        "register-task",
        "verify-task-security",
        "enable-next-logon",
    ];
    let error = if permitted.contains(&stage) {
        stage
    } else {
        "powershell"
    };
    let kind = match output.status.code() {
        Some(23) => io::ErrorKind::AlreadyExists,
        Some(24) => io::ErrorKind::WouldBlock,
        _ => io::ErrorKind::Other,
    };
    Err(io::Error::new(
        kind,
        format!("Startup route operation failed: {error}"),
    ))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    routes: RoutesConfig,
    defer_through_logon: i64,
}

fn later_logon(enrollment: i64, current: i64) -> io::Result<bool> {
    if enrollment <= 0 || current <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid interactive logon timestamp",
        ));
    }
    Ok(current > enrollment)
}

fn execute(mode: &str, enrollment: Option<&Enrollment>) -> io::Result<Layout> {
    let base = program_files()?;
    let sid = user_sid()?;
    let layout = Layout::for_sid(&base, &sid)?;
    let payload = enrollment.map(|_| runtime_payload()).transpose()?;
    let request = serde_json::json!({
        "mode": mode,
        "sid": sid,
        "program_files": base,
        "root": layout.root,
        "user_directory": layout.user_directory,
        "executable": layout.executable,
        "configuration": layout.configuration,
        "lock": layout.lock,
        "task": layout.task,
        "source": payload.as_ref().map(|(path, _)| path),
        "digest": payload.as_ref().map(|(_, digest)| digest),
        "config_text": enrollment.map(serde_json::to_string).transpose()?,
    });
    run_script(&request)?;
    Ok(layout)
}

pub(crate) fn installation_path() -> io::Result<PathBuf> {
    Ok(Layout::for_sid(&program_files()?, &user_sid()?)?.executable)
}

pub(crate) fn install(config: &RoutesConfig) -> io::Result<()> {
    let defer_through_logon = interactive_logon_time()?;
    if defer_through_logon <= 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let enrollment = Enrollment {
        routes: config.clone(),
        defer_through_logon,
    };
    execute("install", Some(&enrollment)).map(|_| ())
}

pub(crate) fn uninstall() -> io::Result<()> {
    execute("uninstall", None).map(|_| ())
}

pub(crate) fn installed_config() -> io::Result<Option<RoutesConfig>> {
    let layout = execute("validate", None)?;
    let file = fs::read(layout.configuration)?;
    let enrollment: Enrollment = serde_json::from_slice(&file)?;
    Ok(
        later_logon(enrollment.defer_through_logon, interactive_logon_time()?)?
            .then_some(enrollment.routes),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_later_interactive_logon_can_start_the_route_worker() {
        assert!(!later_logon(123, 122).unwrap());
        assert!(!later_logon(123, 123).unwrap());
        assert!(later_logon(123, 124).unwrap());
        assert!(later_logon(0, 124).is_err());
        assert!(later_logon(123, -1).is_err());
    }

    #[test]
    fn enrollment_uses_a_non_escapable_per_user_directory_and_task_name() {
        let base = Path::new(r"C:\Program Files");
        let sid = "S-1-5-21-100-200-300-1001";
        let layout = Layout::for_sid(base, sid).unwrap();
        assert_eq!(
            layout.executable,
            base.join("CampusNetworkGuardianRoutes")
                .join(sid)
                .join("route-guardian.exe")
        );
        assert_eq!(layout.task, format!("CampusNetworkGuardian.Routes.{sid}"));
        assert!(Layout::for_sid(base, r"S-1-5-21-1\..\Other").is_err());
        assert!(Layout::for_sid(Path::new(r"Other"), sid).is_err());
    }

    #[test]
    fn absent_scheduled_task_is_treated_as_unenrolled() {
        let fixture = r#"
$ErrorActionPreference = 'Stop'
$lookup = [regex]::Match($production, '(?ms)^function Get-SeeableTask\(.*?^\}').Value
. ([scriptblock]::Create($lookup))
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('')
$name = 'Cng-Isolated-None-' + [guid]::NewGuid().ToString()
if ($null -ne (Get-SeeableTask $folder $name)) { throw 'Expected an absent task' }
"#;
        let script = format!("$production = @'\n{SCRIPT}\n'@\n{fixture}");
        let output = windows_powershell(&script, &[]).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn enrollment_only_registers_a_user_logon_trigger_without_demand_start() {
        assert!(SCRIPT.contains("2 -bor 16 -bor 32"));
        assert!(!SCRIPT.contains(".Run("));
        assert!(!SCRIPT.contains(".RunEx("));

        let fixture = r#"
$ErrorActionPreference = 'Stop'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($production, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Invalid production script' }
$definitionFunction = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'New-RouteDefinition' }, $true)
if ($null -eq $definitionFunction) { throw 'Definition function not found' }
. ([scriptblock]::Create($definitionFunction.Extent.Text))
$service = [pscustomobject]@{}
$service | Add-Member ScriptMethod NewTask {
    $triggers = [pscustomobject]@{
        Kind = $null
        Trigger = [pscustomobject]@{ UserId = $null; Delay = $null }
    }
    $triggers | Add-Member ScriptMethod Create {
        param($kind)
        $this.Kind = $kind
        return $this.Trigger
    }
    $actions = [pscustomobject]@{
        Kind = $null
        Action = [pscustomobject]@{ Path = $null; Arguments = $null; WorkingDirectory = $null }
    }
    $actions | Add-Member ScriptMethod Create {
        param($kind)
        $this.Kind = $kind
        return $this.Action
    }
    [pscustomobject]@{
        RegistrationInfo = [pscustomobject]@{ Description = $null }
        Principal = [pscustomobject]@{ UserId = $null; LogonType = $null; RunLevel = $null }
        Settings = [pscustomobject]@{
            Enabled = $true; AllowDemandStart = $true; StartWhenAvailable = $true
            DisallowStartIfOnBatteries = $true; StopIfGoingOnBatteries = $true
            ExecutionTimeLimit = $null; MultipleInstances = $null
        }
        Triggers = $triggers
        Actions = $actions
    }
}
$request = [pscustomobject]@{
    sid = 'S-1-5-21-100-200-300-1001'
    user_directory = 'C:\Program Files\CampusNetworkGuardianRoutes\test'
    executable = 'C:\Program Files\CampusNetworkGuardianRoutes\test\route-guardian.exe'
}
$actual = New-RouteDefinition $service $request
if ($actual.Triggers.Kind -ne 9 -or $actual.Triggers.Trigger.UserId -ne $request.sid -or
    $actual.Principal.UserId -ne $request.sid -or $actual.Principal.LogonType -ne 3 -or
    $actual.Principal.RunLevel -ne 1 -or $actual.Settings.Enabled -or $actual.Settings.AllowDemandStart -or
    $actual.Settings.StartWhenAvailable -or $actual.Settings.MultipleInstances -ne 2 -or
    $actual.Actions.Kind -ne 0 -or $actual.Actions.Action.Path -cne $request.executable -or
    $actual.Actions.Action.Arguments -cne '--run') {
    throw 'Unexpected task definition'
}
"#;
        let script = format!("$production = @'\n{SCRIPT}\n'@\n{fixture}");
        let output = windows_powershell(&script, &[]).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
