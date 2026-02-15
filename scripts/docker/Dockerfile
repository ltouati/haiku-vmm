FROM debian:bookworm-slim

# Install dependencies for Haiku buildtools and Rust
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake bison bzip2 ca-certificates cmake cpio curl file flex g++ gawk git \
    libcurl4-openssl-dev libssl-dev libzstd-dev make nasm ninja-build python3 \
    texinfo vim wget xz-utils zlib1g-dev \
    && if [ $(uname -m) = "x86_64" ]; then apt-get install -y g++-multilib; fi \
    && rm -rf /var/lib/apt/lists/*

# Build arguments for Haiku revisions
ARG BUILDTOOLS_REV=master
ARG HAIKU_REV=master
ARG ARCHITECTURE=x86_64

# Copy build script from the haiku-nvmm project (we assume we copy it in via build context)
COPY build-toolchain.sh /tmp/
RUN chmod 755 /tmp/build-toolchain.sh

# Build the toolchain
RUN /tmp/build-toolchain.sh $BUILDTOOLS_REV $HAIKU_REV $ARCHITECTURE

# Install Rust (nightly required for build-std)
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain nightly
ENV PATH="/root/.cargo/bin:${PATH}"

# Install rust-src for build-std
RUN rustup component add rust-src

# Copy libnvmm.so to the toolchain sysroot library path
# We know the path from the build script logic: /tools/cross-tools-$ARCH/sysroot/...
COPY libnvmm.so /tools/cross-tools-x86_64/sysroot/boot/system/develop/lib/

# Pre-configuration for cargo to use the Haiku cross-linker
ENV RUSTFLAGS="-C linker=x86_64-unknown-haiku-gcc -C link-arg=-lroot"
ENV TARGET=x86_64-unknown-haiku
ENV PATH="/tools/cross-tools-x86_64/bin:${PATH}"
ENV HAIKU_SYSROOT="/tools/cross-tools-x86_64/sysroot"

WORKDIR /src
