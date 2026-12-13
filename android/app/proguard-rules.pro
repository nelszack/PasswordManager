# Release builds are shrunk by R8. Native code finds these by name, so they
# must keep their names and members.

# JNI entry points: Java_dev_nelszack_passwordmanager_NativeBridge_* in pm-mobile.
-keep class dev.nelszack.passwordmanager.NativeBridge { native <methods>; }

# rustls-platform-verifier's Rust side calls its Kotlin companion over JNI
# (CertificateVerifier and its result types); the AAR ships no keep rules.
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
