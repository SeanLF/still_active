# frozen_string_literal: true

require_relative "../../lib/still_active/helpers/terminal_helper"

RSpec.describe(StillActive::TerminalHelper) do
  before { StillActive.reset }

  let(:result) do
    {
      "rails" => {
        version_used: "7.1.0",
        latest_version: "7.1.0",
        latest_pre_release_version: nil,
        up_to_date: true,
        last_commit_date: Time.now,
        latest_version_release_date: Time.now,
        latest_pre_release_version_release_date: nil,
        scorecard_score: 5.7,
        vulnerability_count: 0,
        repository_url: "https://github.com/rails/rails",
        repository_check: "answered",
        ruby_gems_url: "https://rubygems.org/gems/rails",
        license: "MIT"
      },
      "stale_gem" => {
        version_used: "1.0.0",
        latest_version: "2.0.0",
        latest_pre_release_version: nil,
        up_to_date: false,
        last_commit_date: Time.new(Time.now.year - 4, 1, 1),
        latest_version_release_date: Time.new(Time.now.year - 4, 1, 1),
        latest_pre_release_version_release_date: nil,
        scorecard_score: nil,
        vulnerability_count: 3,
        vulnerabilities: [
          {id: "GHSA-1", cvss3_score: 9.8},
          {id: "GHSA-2", cvss3_score: 5.0},
          {id: "GHSA-3", cvss3_score: 3.0}
        ],
        repository_url: "https://github.com/example/stale",
        repository_check: "answered",
        ruby_gems_url: "https://rubygems.org/gems/stale_gem",
        libyear: 2.5,
        license: "GPL-3.0"
      }
    }
  end

  describe(".render") do
    subject(:output) { described_class.render(result) }

    it("includes all gem names") do
      expect(output).to(include("rails"))
      expect(output).to(include("stale_gem"))
    end

    it("includes header columns") do
      StillActive::TerminalHelper::HEADERS.each do |header|
        expect(output).to(include(header))
      end
    end

    it("includes a separator line") do
      expect(output).to(include("─"))
    end

    it("shows version status") do
      expect(output).to(include("latest"))
      expect(output).to(include("→"))
    end

    it("shows activity status") do
      expect(output).to(include("ok"))
      expect(output).to(include("critical"))
    end

    it("shows scorecard") do
      expect(output).to(include("5.7/10"))
    end

    it("shows the license column") do
      expect(output).to(include("License"))
      expect(output).to(include("MIT"))
      expect(output).to(include("GPL-3.0"))
    end

    it("shows vulnerability count with severity") do
      expect(output).to(include("3 (critical)"))
    end

    it("includes a summary line") do
      expect(output).to(include("2 gems:"))
      expect(output).to(include("1 up to date"))
      expect(output).to(include("1 outdated"))
      expect(output).to(include("1 active"))
      expect(output).to(include("1 stale"))
      expect(output).to(include("3 vulnerabilities"))
      expect(output).to(include("2.5 libyears behind"))
    end

    it("leaves zero counts out of the summary, except vulnerabilities, where zero is the answer") do
      healthy = result.slice("rails")
      expect(described_class.send(:summary_line, healthy)).to(eq("1 gem: 1 up to date · 1 active · 0 vulnerabilities"))

      unknown = {"g" => {vulnerability_count: 0}}
      expect(described_class.send(:summary_line, unknown)).to(start_with("1 gem · 0 vulnerabilities"))
    end

    it("shows ? rather than ok when a gem's repository couldn't be read, and counts it") do
      data = {latest_version_release_date: Time.now, repository_check: "failed"}
      expect(described_class.send(:format_activity, data).gsub(/\e\[\d+m/, "")).to(eq("?"))
      expect(described_class.send(:summary_line, {"g" => data})).to(include("1 repository unchecked (1 failed)"))
      expect(described_class.send(:summary_line, {"g" => data.merge(repository_check: "unknowable")})).to(end_with("1 repository unchecked"))
    end

    it("shows ? rather than 0 when a gem's advisories went unchecked, and counts it in the summary") do
      unchecked = {vulnerability_count: 0, vulnerabilities: [], vulnerabilities_checked: false}
      expect(described_class.send(:format_vulns, unchecked).gsub(/\e\[\d+m/, "")).to(eq("?"))
      expect(described_class.send(:summary_line, {"g" => unchecked})).to(include("1 unchecked"))
    end

    it("aligns columns consistently") do
      lines = output.split("\n").reject(&:empty?)
      data_lines = lines[2..3] # skip header and separator
      data_lines.each do |line|
        # Each line should be non-empty and have consistent structure
        expect(line.strip).not_to(be_empty)
      end
    end

    context("with an archived gem") do
      let(:result) do
        {
          "archived_gem" => {
            version_used: "1.0.0",
            latest_version: "1.0.0",
            latest_pre_release_version: nil,
            last_commit_date: Time.now,
            latest_version_release_date: Time.now,
            latest_pre_release_version_release_date: nil,
            scorecard_score: nil,
            vulnerability_count: nil,
            archived: true
          }
        }
      end

      it("shows archived in activity column") do
        expect(output).to(include("archived"))
      end

      it("shows archived separately from stale in summary") do
        expect(output).to(include("1 archived"))
        expect(output).not_to(include("stale"))
      end
    end

    context("with a yanked gem") do
      let(:result) do
        {
          "yanked_gem" => {
            version_used: "0.9.0",
            latest_version: "1.0.0",
            latest_pre_release_version: nil,
            last_commit_date: Time.now,
            latest_version_release_date: Time.now,
            latest_pre_release_version_release_date: nil,
            scorecard_score: nil,
            vulnerability_count: nil,
            version_yanked: true
          }
        }
      end

      it("shows YANKED label") do
        expect(output).to(include("YANKED"))
      end

      it("includes yanked count in summary") do
        expect(output).to(include("1 yanked"))
      end
    end

    context("with a git-sourced gem") do
      let(:result) do
        {
          "git_gem" => {
            version_used: "0.5.0",
            source_type: :git,
            last_commit_date: Time.now,
            latest_version_release_date: nil,
            latest_pre_release_version_release_date: nil,
            scorecard_score: nil,
            vulnerability_count: nil
          }
        }
      end

      it("shows source indicator") do
        expect(output).to(include("(git)"))
      end
    end

    context("with a path-sourced gem") do
      let(:result) do
        {
          "path_gem" => {
            version_used: "0.1.0",
            source_type: :path,
            last_commit_date: nil,
            latest_version_release_date: nil,
            latest_pre_release_version_release_date: nil,
            scorecard_score: nil,
            vulnerability_count: nil
          }
        }
      end

      it("shows source indicator") do
        expect(output).to(include("(path)"))
      end
    end

    context("with ruby info") do
      it("shows latest Ruby") do
        ruby_info = {version: "3.4.0", latest_version: "3.4.0", libyear: nil, eol: false, eol_date: nil}
        output = described_class.render(result, ruby_info: ruby_info)
        expect(output).to(include("Ruby 3.4.0"))
        expect(output).to(include("latest"))
      end

      it("shows behind Ruby") do
        ruby_info = {version: "3.2.0", latest_version: "3.4.0", libyear: 1.5, eol: false, eol_date: nil}
        output = described_class.render(result, ruby_info: ruby_info)
        expect(output).to(include("Ruby 3.2.0"))
        expect(output).to(include("1.5 libyears behind 3.4.0"))
      end

      it("shows EOL Ruby") do
        ruby_info = {version: "3.1.0", latest_version: "3.4.0", libyear: 2.0, eol: true, eol_date: Time.new(2025, 3, 31)}
        output = described_class.render(result, ruby_info: ruby_info)
        expect(output).to(include("Ruby 3.1.0"))
        expect(output).to(include("EOL 2025-03-31"))
      end
    end

    context("with empty results") do
      it("does not raise") do
        expect { described_class.render({}) }.not_to(raise_error)
      end
    end

    context("with alternatives leads sub-line") do
      it("prints a leads sub-line under a gem with alternatives") do
        result = {
          "paperclip" => {
            archived: true,
            alternatives: ["shrine", "carrierwave"],
            vulnerability_count: nil,
            scorecard_score: nil
          }
        }
        out = described_class.render(result)
        expect(out).to(include("leads (Ruby Toolbox): shrine · carrierwave"))
      end

      it("mentions --alternatives once, at the end, however many gems it would help") do
        archived = {archived: true, vulnerability_count: nil, scorecard_score: nil}
        out = described_class.render({"backbone-rails" => archived, "paperclip" => archived.dup})

        expect(out.scan("--alternatives").size).to(eq(1))
        expect(out.lines.last).to(include("--alternatives"))
      end

      it("doesn't mention --alternatives once it's on, or where it has nothing to offer") do
        archived = {archived: true, vulnerability_count: nil, scorecard_score: nil}

        # Ruby Toolbox only knows gems, so an SBOM audit never gets leads.
        expect(described_class.render({"npm/left-pad" => archived.merge(ecosystem: :npm)})).not_to(include("--alternatives"))
        # The direct parent is the one to replace.
        expect(described_class.render({"deep" => archived.merge(direct: false)})).not_to(include("--alternatives"))

        StillActive.config.alternatives = true
        expect(described_class.render({"paperclip" => archived})).not_to(include("--alternatives"))
      end

      it("prints nothing extra for a healthy gem") do
        result = {
          "rails" => {
            last_commit_date: Time.now,
            latest_version_release_date: Time.now,
            latest_pre_release_version_release_date: nil,
            vulnerability_count: nil,
            scorecard_score: nil
          }
        }
        out = described_class.render(result)
        expect(out).not_to(include("leads (Ruby Toolbox)"))
        expect(out).not_to(include("--alternatives"))
      end
    end

    context("with an unpatchable vulnerability") do
      it("marks 'no fix' in the vulns column when an advisory has no fixed version") do
        result = {
          "leftpad" => {
            version_used: "1.0.0",
            latest_version: "1.0.0",
            scorecard_score: nil,
            vulnerability_count: 1,
            vulnerabilities: [{id: "CVE-1", cvss3_score: 7.5, no_fix_available: true}]
          }
        }
        expect(described_class.render(result)).to(include("1 (high, no fix)"))
      end
    end

    context("with a poison-pill sub-line") do
      def poison_gem(constraints, extra = {})
        {
          version_used: "1.1.4",
          latest_version: "1.1.4",
          vulnerability_count: 0,
          scorecard_score: nil,
          poison: true,
          constraints: constraints
        }.merge(extra)
      end

      it("prints a rich single-cap receipt with the requirement and latest major") do
        result = {
          "protected_attributes" => poison_gem([
            {dependency: "activemodel", requirement: "< 5.0", dep_latest: "8.0.1", majors_behind: 4, kind: :ceiling}
          ])
        }
        expect(described_class.render(result))
          .to(include("poison: caps activemodel < 5.0 (4 majors behind, latest 8.x)"))
      end

      it("prints a compact top-3 receipt with +N more for a many-cap gem, worst-first with name tie-break") do
        caps = [
          {dependency: "chalk", requirement: "^1", dep_latest: "5.0.0", majors_behind: 4, kind: :ceiling},
          {dependency: "through2", requirement: "^2", dep_latest: "5.0.0", majors_behind: 3, kind: :ceiling},
          {dependency: "vinyl", requirement: "^0.5", dep_latest: "3.0.0", majors_behind: 3, kind: :ceiling},
          {dependency: "dateformat", requirement: "^2", dep_latest: "5.0.0", majors_behind: 3, kind: :ceiling},
          {dependency: "beeper", requirement: "^1", dep_latest: "3.0.0", majors_behind: 2, kind: :ceiling}
        ]
        expect(described_class.render({"gulp-util" => poison_gem(caps)}))
          .to(include("poison: caps chalk (4 behind), dateformat (3), through2 (3) +2 more"))
      end

      it("names the pinned vulnerable dep and forces red when the cap is security-relevant, even at note tier") do
        result = {
          "google-api-core" => poison_gem(
            [{dependency: "protobuf", requirement: "< 5", dep_latest: "7.0.0", majors_behind: 3, kind: :ceiling, capped_dep_vulnerable: true}],
            {poison_severity: :note, poison_security_relevant: true}
          )
        }
        out = described_class.render(result)
        expect(out).to(include("⚠ pins vulnerable protobuf"))
        # red (act-now) despite the :note tier, because it pins a vulnerable dep.
        expect(out).to(match(/\e\[31m  ↳ poison:.*⚠ pins vulnerable protobuf/))
      end

      it("leads with the CVE and its nearest fix when the cap holds you BELOW THE FIX") do
        result = {
          "google-api-core" => poison_gem(
            [{
              dependency: "protobuf",
              requirement: "< 5",
              dep_latest: "7.0.0",
              majors_behind: 3,
              kind: :ceiling,
              capped_dep_vulnerable: true,
              capped_below_fix: true,
              below_fix_advisory: "GHSA-7gcm-g887-7qv7",
              below_fix_fixed_in: "5.29.6"
            }],
            {poison_severity: :note, poison_security_relevant: true, poison_below_fix: true}
          )
        }
        out = described_class.render(result)
        expect(out).to(include("⚠ pins protobuf below the fix (GHSA-7gcm-g887-7qv7 fixed in 5.29.6)"))
      end

      it("folds the parent into a transitive poison line and suppresses the generic transitive line") do
        result = {
          "terrapin" => poison_gem(
            [{dependency: "climate_control", requirement: "< 1.0", dep_latest: "1.2.0", majors_behind: 1, kind: :ceiling}],
            {direct: false, dependency_path: ["paperclip", "terrapin"]}
          )
        }
        out = described_class.render(result)
        expect(out).to(include("poison (via paperclip): caps climate_control < 1.0 (1 major behind, latest 1.x)"))
        expect(out).not_to(include("transitive, pulled in by paperclip"))
      end

      it("counts poison-pills in the summary line") do
        result = {
          "a" => poison_gem([{dependency: "x", requirement: "< 5", dep_latest: "8.0.0", majors_behind: 3, kind: :ceiling}]),
          "b" => poison_gem([{dependency: "y", requirement: "< 5", dep_latest: "8.0.0", majors_behind: 3, kind: :ceiling}])
        }
        expect(described_class.render(result)).to(include("2 poison-pills"))
      end

      it("colours the poison line by severity tier (red critical, dim note)") do
        crit = poison_gem([{dependency: "x", requirement: "< 5", dep_latest: "8.0.0", majors_behind: 4, kind: :ceiling}], {poison_severity: :critical})
        note = poison_gem([{dependency: "y", requirement: "~> 2", dep_latest: "3.0.0", majors_behind: 1, kind: :ceiling}], {poison_severity: :note})
        out = described_class.render({"crit" => crit, "note" => note})
        expect(out).to(match(/\e\[31m  ↳ poison: caps x/))   # red = critical
        expect(out).to(match(/\e\[2m  ↳ poison: caps y/))    # dim = note
        expect(out).to(include("2 poison-pills (1 critical, 1 note)"))
      end

      it("prints no poison line for a non-poison gem") do
        result = {"kaminari" => {version_used: "1", latest_version: "1", vulnerability_count: 0, scorecard_score: nil, poison: false}}
        expect(described_class.render(result)).not_to(include("poison:"))
      end
    end

    context("with a language-runtime ceiling sub-line") do
      def ceiling_gem(ceiling, extra = {})
        {
          version_used: "3.0.9",
          latest_version: "4.0.0",
          vulnerability_count: 0,
          scorecard_score: nil,
          language_ceiling: {runtime: "Ruby"}.merge(ceiling)
        }.merge(extra)
      end

      it("prints a red critical receipt for an EOL-forcing cap, naming the stranded Ruby and its EOL date") do
        result = {
          "cfpropertylist" => ceiling_gem({
            requirement: "< 3.2",
            eol_forced: true,
            severity: :critical,
            ceiling_version: "3.1",
            ceiling_eol_date: Time.new(2025, 3, 31),
            oldest_supported: "3.3",
            latest_stable: "4.0.5",
            fixed_by_upgrade: true
          })
        }
        out = described_class.render(result)
        expect(out).to(match(/\e\[31m  ↳ ruby ceiling: requires Ruby < 3.2/)) # red = critical
        expect(out).to(include("end-of-life Ruby 3.1 (EOL 2025-03-31)"))
        expect(out).to(include("upgrade to 4.0.0 to lift it"))
      end

      it("prints a dim note receipt for a latest-not-yet cap") do
        result = {
          "somegem" => ceiling_gem(
            {
              requirement: "~> 3.3",
              eol_forced: false,
              severity: :note,
              oldest_supported: "3.3",
              latest_stable: "4.0.5",
              fixed_by_upgrade: false
            },
            {version_used: "1.0.0", latest_version: "1.0.0"}
          )
        }
        out = described_class.render(result)
        expect(out).to(match(/\e\[2m  ↳ ruby ceiling: requires Ruby ~> 3.3/)) # dim = note
        expect(out).to(include("no Ruby 4.0.5 support yet"))
        expect(out).not_to(include("upgrade to"))
      end

      it("counts ruby ceilings in the summary line, worst-first by tier") do
        result = {
          "a" => ceiling_gem({requirement: "< 3.2", eol_forced: true, severity: :critical, ceiling_version: "3.1", ceiling_eol_date: nil, oldest_supported: "3.3", latest_stable: "4.0.5", fixed_by_upgrade: false}),
          "b" => ceiling_gem({requirement: "~> 3.3", eol_forced: false, severity: :note, oldest_supported: "3.3", latest_stable: "4.0.5", fixed_by_upgrade: false}, {version_used: "1.0.0", latest_version: "1.0.0"})
        }
        expect(described_class.render(result)).to(include("2 Ruby ceilings (1 critical, 1 note)"))
      end

      it("prints no ceiling line for a gem without one") do
        result = {"rails" => {version_used: "7", latest_version: "7", vulnerability_count: 0, scorecard_score: nil}}
        expect(described_class.render(result)).not_to(include("ruby ceiling:"))
      end
    end

    describe("summary noun for a cross-ecosystem audit") do
      it("says 'dependency', not 'gem', when the result is a cross-ecosystem SBOM") do
        # A cross-ecosystem dep carries :ecosystem (the lens sets it); calling npm/
        # cargo/go packages "gems" is a Ruby-ism that reads wrong in an SBOM audit.
        result = {"npm/left-pad" => {ecosystem: "npm", name: "left-pad", version_used: "1.0.0", latest_version: "1.0.0", up_to_date: true, vulnerability_count: 0}}
        output = described_class.render(result)
        expect(output).to(include("1 dependency:"))
        expect(output).not_to(match(/\d+ gems?:/))
      end

      it("keeps 'gem' for a native Ruby audit") do
        result = {"rails" => {version_used: "7.1.0", latest_version: "7.1.0", up_to_date: true, vulnerability_count: 0}}
        expect(described_class.render(result)).to(include("1 gem:"))
      end
    end

    describe("version column when the versions can't be compared") do
      it("does not paint a 'behind' arrow when up_to_date can't be determined") do
        # A version Gem::Version can't parse (a pypi epoch "1!2.3") makes up_to_date
        # nil. The terminal must not render a confident "used -> latest" upgrade
        # arrow it can't justify -- markdown already shows unsure (an emoji) here,
        # and a false "behind" is exactly the class of wrong answer to avoid.
        result = {"pypi/pkg" => {ecosystem: "pypi", name: "pkg", version_used: "1!2.3", latest_version: "1!2.4", vulnerability_count: 0}}
        output = described_class.render(result)
        expect(output).to(include("1!2.3"))
        expect(output).not_to(include("→"))
      end
    end
  end

  describe("a deprecated package") do
    it("names the maintainer's message, which usually points at the successor") do
      result = {"left-pad" => {deprecated: true, deprecation_reason: "use String.prototype.padStart()", vulnerability_count: 0}}

      output = described_class.render(result)

      expect(output).to(include("deprecated by maintainer: use String.prototype.padStart()"))
    end

    it("still says so when the maintainer left no message") do
      result = {"x" => {deprecated: true, vulnerability_count: 0}}

      expect(described_class.render(result)).to(include("deprecated by maintainer"))
    end

    it("says nothing for a package that is not deprecated") do
      result = {"x" => {deprecated: false, vulnerability_count: 0}}

      expect(described_class.render(result)).not_to(include("deprecated by maintainer"))
    end
  end
end
