require 'puppet_x'
require 'puppet/util/execution'

# Shared helper to run the PowerShell bridge scripts.
module PuppetX::WindowsFirewallPowershell
  # Arguments placed before `-File <script>`
  # -NoProfile avoids loading user/machine profiles (memory, startup time and side effects)
  # -NonInteractive makes sure the bridge never waits for user input
  POWERSHELL_ARGS = ['powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass'].freeze

  def self.command(script)
    POWERSHELL_ARGS + ['-File', script]
  end

  def self.execute(cmd)
    Puppet::Util::Execution.execute(cmd)
  end
end
