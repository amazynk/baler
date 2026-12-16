# Homebrew cask template for baler. release.yml fills @VERSION@ and @SHA256@ (of the
# universal .dmg); submit to a tap (e.g. amazynk/homebrew-tap, Casks/baler.rb)
# or to homebrew/cask once notable enough.
# Community: https://amazynk.com/discord/?source=baler
cask "baler" do
  version "@VERSION@"
  sha256 "@SHA256@"

  url "https://github.com/amazynk/baler/releases/download/v#{version}/baler-#{version}-macos-universal.dmg"
  name "Baler"
  desc "Fast, safe archiver for every format"
  homepage "https://amazynk.com/baler"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :big_sur"

  app "Baler.app"
  binary "#{appdir}/Baler.app/Contents/MacOS/baler"

  zap trash: [
    "~/Library/Application Support/baler",
    "~/Library/Saved Application State/com.amazynk.Baler.savedState",
    "~/Library/Services/Compress to 7z with Baler.workflow",
    "~/Library/Services/Compress to zip with Baler.workflow",
    "~/Library/Services/Extract Here with Baler.workflow",
    "~/Library/Services/Extract to Folder with Baler.workflow",
    "~/Library/Services/Test Archive with Baler.workflow",
  ]
end
