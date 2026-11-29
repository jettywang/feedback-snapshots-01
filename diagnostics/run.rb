# frozen_string_literal: true

require_relative "diagnose"
require_relative "render"

# Usage:
#   ruby -Ilib diagnostics/run.rb          # Markdown matrix
#   ruby -Ilib diagnostics/run.rb --json   # JSON only
#   ruby -Ilib diagnostics/run.rb --both   # Markdown then JSON
if $PROGRAM_NAME == __FILE__
  runs = ApprovalDiagnostics.run_all

  case ARGV
  when []
    puts ApprovalDiagnostics::Render.markdown(runs)
  when ["--json"]
    puts ApprovalDiagnostics::Render.json(runs)
  when ["--both"]
    puts ApprovalDiagnostics::Render.markdown(runs)
    puts
    puts ApprovalDiagnostics::Render.json(runs)
  else
    abort "usage: ruby -Ilib diagnostics/run.rb [--json|--both]"
  end
end
