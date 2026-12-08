# frozen_string_literal: true
# Single entry point for every lab peer.  The launcher runs the same command
# in up to four containers with LAB_PEER=0..3; roles coordinate through the
# cutover_coord table on NEW and artifacts in cutover_lab/runs/<tag>/.
#
#   python3 .feedback/lab.py --peers 4 --seconds 240 -- \
#     ruby -I/work/lib cutover_lab/run_peer.rb

require_relative 'common'
require_relative 'stock_listener'
require_relative 'workload'
require_relative 'role_coordinator'
require_relative 'role_old_writer'
require_relative 'role_new_writer'
require_relative 'role_observer'

case CutoverLab::PEER
when 0 then RoleCoordinator.run
when 1 then RoleOldWriter.run
when 2 then RoleNewWriter.run
when 3 then RoleObserver.run
else
  warn "unknown LAB_PEER=#{CutoverLab::PEER}"
  exit 2
end
