# frozen_string_literal: true
def run(label, path)
  puts "\n########## #{label} ##########"
  system("ruby", path) or abort("#{label} failed")
end
run("Guarantee suite (9 checks)", File.expand_path("../test/run_all.rb", __dir__))
run("Continuous-load integration", File.expand_path("../test/integration_continuous.rb", __dir__))
run("Long-running worker smoke", File.expand_path("worker_smoke.rb", __dir__))
run("End-to-end demo", File.expand_path("demo.rb", __dir__))
puts "\nALL CHECKS PASSED"
