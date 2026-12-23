//! Thin Android adapter; all vault rules live in the shared Rust implementation.

// Every request catches panics before they cross JNI; under `panic = "abort"`
// one would kill the app instead. Build with the dev or `android` profile.
#[cfg(all(target_os = "android", panic = "abort"))]
compile_error!("pm-mobile must unwind on Android; build it with the `android` profile");
#[cfg(target_os = "android")]
mod android {
    use jni::{
        EnvUnowned,
        errors::ThrowRuntimeExAndDefault,
        objects::{JByteArray, JClass, JObject, JString},
    };
    use pm_core::mobile::{Binary, Cancellation, MobileVault};
    use std::{
        path::PathBuf,
        sync::{Mutex, OnceLock},
    };
    use zeroize::Zeroizing;

    static CANCELLED: Cancellation = Cancellation::new();
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_nelszack_passwordmanager_NativeBridge_invalidate(
        _: EnvUnowned<'_>,
        _: JClass<'_>,
    ) {
        CANCELLED.signal();
    }

    /// Calls may arrive from several app threads. The vault serializes its
    /// own state and releases it during network transfers, so a sync never
    /// blocks autofill.
    static VAULT: OnceLock<MobileVault> = OnceLock::new();
    static INIT: Mutex<()> = Mutex::new(());

    /// The process-wide vault, created on first use in the app's directory.
    fn vault(directory: String) -> Result<&'static MobileVault, String> {
        if VAULT.get().is_none() {
            let _init = INIT.lock().map_err(|_| "Mobile initialization failed")?;
            if VAULT.get().is_none() {
                let mut vault = MobileVault::new(PathBuf::from(directory))?;
                vault.set_cancellation(&CANCELLED);
                let _ = VAULT.set(vault);
            }
        }
        VAULT
            .get()
            .ok_or_else(|| "Mobile initialization failed".into())
    }

    /// Adds the error code and current session (see `mobile::envelope`).
    fn envelope(result: Result<serde_json::Value, String>) -> serde_json::Value {
        pm_core::mobile::envelope(VAULT.get(), result)
    }

    /// Like `call`, with file content as raw bytes in both directions:
    /// `data` (may be null) is the request's content, and the reply is one
    /// array holding a 4-byte big-endian JSON length, the JSON envelope, and
    /// then any file content the operation returned.
    ///
    /// `key` (may be null) is key material: a password's UTF-8 bytes, a key
    /// file, or biometric material. It is the only way key material reaches
    /// Rust, and key material Rust returns comes back as the reply content.
    /// Both copies made here are wiped when dropped; the app wipes its own.
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_nelszack_passwordmanager_NativeBridge_callBytes<'local>(
        mut unowned: EnvUnowned<'local>,
        _: JClass<'local>,
        context: JObject<'local>,
        directory: JString<'local>,
        request: JString<'local>,
        data: JByteArray<'local>,
        key: JByteArray<'local>,
    ) -> JByteArray<'local> {
        unowned
            .with_env(|env| -> jni::errors::Result<JByteArray<'local>> {
                rustls_platform_verifier::android::init_with_env(env, context)?;
                let directory = directory.try_to_string(env)?;
                let request = Zeroizing::new(request.try_to_string(env)?);
                let bytes = |array: &JByteArray<'local>| -> jni::errors::Result<_> {
                    Ok(if array.is_null() {
                        None
                    } else {
                        Some(Zeroizing::new(env.convert_byte_array(array)?))
                    })
                };
                let binary = Binary {
                    data: bytes(&data)?,
                    key: bytes(&key)?,
                };
                let (result, content) =
                    match vault(directory).and_then(|vault| vault.call_binary(&request, binary)) {
                        Ok((value, content)) => (Ok(value), content),
                        Err(error) => (Err(error), None),
                    };
                let mut envelope = envelope(result);
                let text = Zeroizing::new(envelope.to_string());
                pm_core::mobile::wipe_response(&mut envelope);
                let content = content.unwrap_or_default();
                let reply = JByteArray::new(env, 4 + text.len() + content.len())?;
                let header = (text.len() as u32).to_be_bytes();
                // SAFETY: u8 and i8 have the same size and alignment; the bits pass unchanged.
                let signed = |bytes: &[u8]| -> &[i8] { unsafe { std::mem::transmute(bytes) } };
                reply.set_region(env, 0, signed(&header))?;
                reply.set_region(env, 4, signed(text.as_bytes()))?;
                reply.set_region(env, (4 + text.len()) as i32, signed(&content))?;
                Ok(reply)
            })
            .resolve::<ThrowRuntimeExAndDefault>()
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_nelszack_passwordmanager_NativeBridge_call<'local>(
        mut unowned: EnvUnowned<'local>,
        _: JClass<'local>,
        context: JObject<'local>,
        directory: JString<'local>,
        request: JString<'local>,
    ) -> JString<'local> {
        unowned
            .with_env(|env| -> jni::errors::Result<JString<'local>> {
                // reqwest uses Android's certificate verifier. Initialize its JVM
                // context and bundled Kotlin verifier before constructing any client.
                rustls_platform_verifier::android::init_with_env(env, context)?;
                let directory = directory.try_to_string(env)?;
                let request = Zeroizing::new(request.try_to_string(env)?);
                let text = match vault(directory) {
                    Ok(vault) => vault.call_json(&request),
                    Err(error) => Zeroizing::new(envelope(Err(error)).to_string()),
                };
                JString::from_str(env, &*text)
            })
            .resolve::<ThrowRuntimeExAndDefault>()
    }
}
