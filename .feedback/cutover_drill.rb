# frozen-string-literal: true

# Conventional entry point for the FB-20261209-SS-T18 device-group cutover
# drill.  The full scenario lives in device_group_cutover_drill.rb; the flag
# lets the loaded file run its command-line entry even though $PROGRAM_NAME is
# this alias.
$DEVICE_GROUP_DRILL_ALIAS = true
load File.expand_path('device_group_cutover_drill.rb', __dir__)
