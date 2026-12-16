require 'puppet_x'
require 'puppet/util/execution'

# Shared helper to run the PowerShell bridge scripts.
#
# When puppetlabs/pwshlib (ruby-pwsh) is available, every call of a run is
# executed in one persistent PowerShell process (the same mechanism used by
# puppetlabs/powershell and the DSC modules). Otherwise a new powershell.exe
# is spawned for each call (one per rule change, ~1-3 s each: CLR startup +
# Import-Module NetSecurity), which makes purging hundreds of rules slow.
module PuppetX::WindowsFirewallPowershell
  # Arguments placed before `-File <script>`
  # -NoProfile avoids loading user/machine profiles (memory, startup time and side effects)
  # -NonInteractive makes sure the bridge never waits for user input
  POWERSHELL_ARGS = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass'].freeze

  # Parameter name token (e.g. `-Name`), as recognised by `powershell.exe -File`
  PARAMETER_PATTERN = %r{\A-[A-Za-z]\w*\z}.freeze

  def self.command(script)
    POWERSHELL_ARGS + ['-File', script]
  end

  # Run the bridge `script` with `args` (target followed by parameters) and return stdout
  def self.run(script, args)
    return Puppet::Util::Execution.execute(command(script) + args) unless persistent_session?

    code = "& #{ps_quote(script)} #{to_ps_arguments(args).join(' ')}"
    result = manager.execute(code)
    stdout = result[:stdout].to_s
    if result[:exitcode] != 0 || result[:errormessage]
      message = [result[:errormessage], result[:stderr], stdout].flatten.compact.map(&:to_s).reject(&:empty?).join("\n")
      raise Puppet::ExecutionFailure, "Execution of '#{code}' returned #{result[:exitcode]}: #{message}"
    end
    stdout
  end

  def self.persistent_session?
    return @persistent_session unless @persistent_session.nil?
    @persistent_session = begin
      require 'ruby-pwsh'
      Pwsh::Manager.windows_powershell_supported?
    rescue LoadError
      Puppet.debug('(windows_firewall) ruby-pwsh (puppetlabs/pwshlib) not available, spawning powershell.exe for each call')
      false
    end
  end

  def self.manager
    Pwsh::Manager.instance(Pwsh::Manager.powershell_path, Pwsh::Manager.powershell_args)
  end

  # Convert arguments to PowerShell tokens: parameter names are kept as is, values are single-quoted.
  # Values are first converted to exactly what `powershell.exe -File` received before (see cmdline_value)
  # so that the behaviour of both execution modes is identical.
  def self.to_ps_arguments(args)
    previous_was_parameter = false
    args.map do |arg|
      if !previous_was_parameter && arg.to_s =~ PARAMETER_PATTERN
        previous_was_parameter = true
        arg.to_s
      else
        previous_was_parameter = false
        ps_quote(cmdline_value(arg.to_s))
      end
    end
  end

  # Value received by powershell.exe -File for an argument passed through Puppet::Util::Execution.execute:
  # Puppet wraps arguments containing spaces in double quotes (escaping inner quotes as \"), then Windows
  # splits the command line with the CommandLineToArgvW rules (backslashes, quotes).
  # e.g. '""' (empty description) is received as an empty string.
  def self.cmdline_value(part)
    fragment = part.include?(' ') ? %("#{part.gsub(%r{"}, '\"')}") : part
    value = +''
    backslashes = 0
    fragment.each_char do |char|
      if char == '\\'
        backslashes += 1
      elsif char == '"'
        value << ('\\' * (backslashes / 2))
        value << '"' if backslashes.odd?
        backslashes = 0
      else
        value << ('\\' * backslashes) << char
        backslashes = 0
      end
    end
    value << ('\\' * backslashes)
  end

  # Single-quoted PowerShell string (PowerShell also treats typographic single quotes as quotes)
  def self.ps_quote(value)
    "'" + value.to_s.gsub(%r{['‘’‚‛]}) { |quote| quote * 2 } + "'"
  end
end
