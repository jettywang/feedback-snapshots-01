# The selected context specs need the SDK but not the full-suite coverage setup.
require "open_feature/sdk"
$LOADED_FEATURES << File.expand_path("../spec/spec_helper.rb", __dir__)
