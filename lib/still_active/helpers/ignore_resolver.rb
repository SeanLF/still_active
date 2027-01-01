# frozen_string_literal: true

module StillActive
  # Matches --ignore entries to the audited dependencies, so an entry that can't
  # apply is reported rather than silently ignored.
  #
  # `names` maps each dependency's identity to its package name: "npm/left-pad" =>
  # "left-pad" in an SBOM audit, "rails" => "rails" in a Gemfile one. A bare name
  # counts when only one ecosystem has it. When several do, it matches none of them,
  # since ignoring the wrong one would hide a finding.
  module IgnoreResolver
    extend self

    # Returns [identities to ignore, warnings].
    def resolve(entries, names)
      warnings = []
      ignored = entries.filter_map do |entry|
        next entry if names.key?(entry)

        matches = names.select { |_identity, name| name == entry }.keys
        next matches.first if matches.one?

        warnings << "--ignore=#{entry} matches nothing: #{reason(matches)}"
        nil
      end
      [ignored.uniq, warnings]
    end

    private

    def reason(matches)
      return "it is not in the audited dependencies" if matches.empty?

      "more than one ecosystem has it; use #{matches.sort.join(" or ")}"
    end
  end
end
