# frozen_string_literal: true

RSpec.describe(StillActive::IgnoreResolver) do
  let(:names) do
    {
      "npm/left-pad" => "left-pad",
      "npm/@babel/core" => "@babel/core",
      "npm/redis" => "redis",
      "pypi/redis" => "redis"
    }
  end

  it("matches a full identity") do
    expect(described_class.resolve(["pypi/redis"], names)).to(eq([["pypi/redis"], []]))
  end

  it("matches a bare name that only one ecosystem has, scoped or not") do
    expect(described_class.resolve(["left-pad", "@babel/core"], names)).to(eq([["npm/left-pad", "npm/@babel/core"], []]))
  end

  it("matches neither when two ecosystems have the name, and says which to choose from") do
    ignored, warnings = described_class.resolve(["redis"], names)

    expect(ignored).to(be_empty)
    expect(warnings).to(contain_exactly(a_string_including("npm/redis or pypi/redis")))
  end

  it("reports an entry that matches nothing") do
    ignored, warnings = described_class.resolve(["lef-pad"], names)

    expect(ignored).to(be_empty)
    expect(warnings).to(contain_exactly(a_string_including("--ignore=lef-pad matches nothing")))
  end
end
