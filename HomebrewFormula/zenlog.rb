class Zenlog < Formula
  desc "Turns a huge log into a 30-line digest with the first failure on top"
  homepage "https://github.com/PedroACFerreira/ZenLog"
  version "0.1.0"
  license any_of: ["MIT", "Unlicense"]

  # Official v0.1.0 release SHA-256 digests from SHA256SUMS.
  on_macos do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "9b29899a4873f2ef4ac0408383e402a52387d2b57afb1b44481d8da8e89e4238"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "57ad68e155a56f689c38ebd05d15c0ba9d4e2a54c7ecc1e314693d8a0c3d5c17"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "872a1bfc0341077594c535b85f0f28f9bb5be30a38e3c0e349b0bd127689a5ce"
    end
    on_intel do
      url "https://github.com/PedroACFerreira/ZenLog/releases/download/v#{version}/zenlog-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "7f3f4fb09900a72a40568a9d9959113c384da9373f712005150e5c49f3d83d5e"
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
