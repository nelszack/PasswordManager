package dev.nelszack.passwordmanager

import android.content.Intent
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.credentials.*
import androidx.credentials.exceptions.*
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import org.json.JSONObject

@RequiresApi(34)
class CredentialActivity : VaultActivity() {
    override val showsCredentialNotices = false

    private var handlingCredential = false
    /**
     * The caller's origin for a passkey request, verified (Digital Asset Links for apps) while the
     * user unlocks. Consent screens join it, so nothing is shown or signed before it succeeds;
     * leaving the activity cancels it.
     */
    private var association: Overlapped<String>? = null

    private fun startAssociation() {
        val rpAndCaller =
            when (intent.getStringExtra("mode")) {
                "create" ->
                    PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)?.let { provider ->
                        (provider.callingRequest as? CreatePublicKeyCredentialRequest)?.let {
                            JSONObject(it.requestJson).getJSONObject("rp").getString("id") to
                                provider.callingAppInfo
                        }
                    }
                "get" ->
                    PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.let { provider ->
                        provider.credentialOptions
                            .filterIsInstance<GetPublicKeyCredentialOption>()
                            .firstOrNull()
                            ?.let { JSONObject(it.requestJson).getString("rpId") to provider.callingAppInfo }
                    }
                else -> null
            } ?: return
        val (rp, caller) = rpAndCaller
        val context = applicationContext
        val cancellation = android.os.CancellationSignal()
        association =
            Overlapped(
                Vault.lookups,
                { CallerIdentity.passkeyOrigin(context, caller, rp, cancellation) },
                cancellation::cancel,
            )
    }

    private fun verifiedOrigin(): String =
        checkNotNull(association) { "Missing caller verification" }.await()

    override fun onDestroy() {
        association?.cancel()
        association = null
        super.onDestroy()
    }

    private fun clientHash(origin: String, hash: ByteArray?): String? {
        if (!origin.startsWith("https://")) return null
        check(hash != null && hash.size == 32) {
            "The browser did not provide a valid client-data hash"
        }
        return DeviceKeys.encode(hash)
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        setResult(RESULT_CANCELED)
        // A malformed request fails later, in the provider's own error path after authentication.
        runCatching { startAssociation() }
        unlock({ guarded { handle() } }, fresh = true)
    }

    private fun handle() {
        handlingCredential = true
        when (intent.getStringExtra("mode")) {
            "unlock" -> {
                val request =
                    PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
                        ?: return finish()
                task({ VaultCredentialService.entries(this, request) }) { response ->
                    val result = Intent()
                    PendingIntentHandler.setBeginGetCredentialResponse(result, response)
                    setResult(RESULT_OK, result)
                    finish()
                }
            }
            "create" -> {
                checkCaller(
                    PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                        ?.callingAppInfo
                )
                create()
            }
            "get" -> {
                checkCaller(
                    PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.callingAppInfo
                )
                get()
            }
            else -> finish()
        }
    }

    /** The allow list may change while the person unlocks; the provider's error path reports it. */
    private fun checkCaller(caller: androidx.credentials.provider.CallingAppInfo?) =
        check(VaultCredentialService.allowed(this, caller)) { "App not allowed" }

    override fun showFailure(error: Throwable) {
        if (!handlingCredential) {
            super.showFailure(error)
            return
        }
        val result = Intent()
        if (intent.getStringExtra("mode") == "create") {
            val exception =
                when {
                    error.message == "CredentialExcluded" ->
                        CreatePublicKeyCredentialDomException(InvalidStateError())
                    error.message?.contains("supported", ignoreCase = true) == true ->
                        CreatePublicKeyCredentialDomException(NotSupportedError())
                    else -> CreateCredentialUnknownException("Could not create credential")
                }
            PendingIntentHandler.setCreateCredentialException(result, exception)
        } else
            PendingIntentHandler.setGetCredentialException(
                result,
                GetCredentialUnknownException("Could not retrieve credential"),
            )
        setResult(RESULT_OK, result)
        finish()
    }

    private fun create() {
        val provider =
            PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return finish()
        when (val request = provider.callingRequest) {
            is CreatePublicKeyCredentialRequest -> {
                val options = JSONObject(request.requestJson)
                val rp = options.getJSONObject("rp").getString("id")
                lookupTask({ verifiedOrigin() }) {
                    origin ->
                    page("Create passkey")
                    label(
                        "Website: $rp\nRequested by: $origin\nAccount: ${options.getJSONObject("user").getString("name")}"
                    )
                    val submission = Submission()
                    lateinit var controls: List<android.view.View>
                    val create = button("Create and save passkey") {
                        submit(submission, controls, {
                            val response =
                                Vault.request(
                                    "passkey_create",
                                    "origin" to origin,
                                    "request" to options,
                                    "client_hash" to clientHash(origin, request.clientDataHash),
                                ) as JSONObject
                            // The calling app gets its passkey without waiting for sync.
                            Vault.queueSync()
                            response
                        }) { response ->
                            val result = Intent()
                            PendingIntentHandler.setCreateCredentialResponse(
                                result,
                                CreatePublicKeyCredentialResponse(response.toString()),
                            )
                            setResult(RESULT_OK, result)
                            finish()
                        }
                    }
                    controls = listOf(create, button("Cancel") { finish() })
                }
            }
            is CreatePasswordRequest -> {
                task({ CallerIdentity.passwordOrigin(this, provider.callingAppInfo) }) { origin ->
                    LoginSaveReview(this, layout, ::guarded).show(
                        origin,
                        request.id,
                        request.password,
                    ) {
                        val result = Intent()
                        PendingIntentHandler.setCreateCredentialResponse(
                            result,
                            CreatePasswordResponse(),
                        )
                        setResult(RESULT_OK, result)
                        finish()
                    }
                }
            }
            else -> {
                val result = Intent()
                PendingIntentHandler.setCreateCredentialException(
                    result,
                    CreateCredentialUnsupportedException(),
                )
                setResult(RESULT_OK, result)
                finish()
            }
        }
    }

    private fun get() {
        val provider =
            PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return finish()
        val id = intent.getLongExtra("id", -1L)
        check(id > 0) { "Missing selected credential" }
        val publicKey =
            provider.credentialOptions
                .filterIsInstance<GetPublicKeyCredentialOption>()
                .firstOrNull()
        if (publicKey != null) {
            val options = JSONObject(publicKey.requestJson)
            val rp = options.getString("rpId")
            lookupTask({
                val origin = verifiedOrigin()
                Vault.request("passkey_validate", "id" to id, "request" to options)
                origin
            }) { origin ->
                page("Sign in with passkey")
                label("Website: $rp\nRequested by: $origin")
                val submission = Submission()
                lateinit var controls: List<android.view.View>
                val approve = button("Approve sign-in") {
                    submit(submission, controls, {
                        Vault.request(
                            "passkey_get",
                            "id" to id,
                            "request" to options,
                            "origin" to origin,
                            "client_hash" to clientHash(origin, publicKey.clientDataHash),
                        ) as JSONObject
                    }) { response ->
                        val result = Intent()
                        PendingIntentHandler.setGetCredentialResponse(
                            result,
                            GetCredentialResponse(PublicKeyCredential(response.toString())),
                        )
                        setResult(RESULT_OK, result)
                        finish()
                    }
                }
                controls = listOf(approve, button("Cancel") { finish() })
            }
        } else {
            val option =
                provider.credentialOptions.filterIsInstance<GetPasswordOption>().firstOrNull()
                    ?: return finish()
            task({
                val origin = CallerIdentity.passwordOrigin(this, provider.callingAppInfo)
                val login = Vault.json("login", "origin" to origin, "id" to id)
                check(
                    option.allowedUserIds.isEmpty() ||
                        login.getString("username") in option.allowedUserIds
                ) {
                    "Login is excluded by the requester"
                }
                origin to login
            }) { (origin, login) ->
                page("Sign in")
                label("Website or app: $origin\nAccount: ${login.getString("username")}")
                val submission = Submission()
                lateinit var controls: List<android.view.View>
                val fill = button("Fill selected login") {
                    submit(submission, controls, { Vault.json("login", "origin" to origin, "id" to id) }) {
                        current ->
                        val result = Intent()
                        PendingIntentHandler.setGetCredentialResponse(
                            result,
                            GetCredentialResponse(
                                PasswordCredential(
                                    current.getString("username"),
                                    current.getString("password"),
                                )
                            ),
                        )
                        setResult(RESULT_OK, result)
                        finish()
                    }
                }
                controls = listOf(fill, button("Cancel") { finish() })
            }
        }
    }
}
