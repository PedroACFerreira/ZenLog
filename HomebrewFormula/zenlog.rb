class Zenlog < Formula
  desc "Turns a huge log into a 30-line digest with the first failure on top"
  homepage "https://github.com/PedroACFerreira/ZenLog"
  version "0.1.0"
  license any_of: ["MIT", "Unlicense"]

  # The zero checksums are placeholders. Fill them in from SHA256SUMS after each
  # release (see .github/RELEASE-CHECKLIST.md).
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  head do
    url "https://github.com/PedroACFerreira/ZenLog.git", branch: "main"
    depends_on "rust" => :build
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args
    else
      zlog_bin = (buildpath/"zlog").exist? ? buildpath/"zlog" : Dir[buildpath/"*/zlog"].first
      odie "zlog binary not found in archive" unless zlog_bin
      bin.install zlog_bin
    end
  end

  test do
    (testpath/"app.log").write <<~EOS
      2026-01-01T00:00:00Z INFO server started
      2026-01-01T00:00:01Z ERROR database connection refused
    EOS
    ENV["ZLOG_CACHE_DIR"] = (testpath/"cache").to_s
    assert_match "database connection refused", shell_output("#{bin}/zlog --llm app.log")
    assert_match version.to_s, shell_output("#{bin}/zlog --version")
  end
end
