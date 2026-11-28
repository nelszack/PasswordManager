package dev.nelszack.passwordmanager

import android.view.View
import android.view.ViewGroup
import android.widget.Button
import androidx.core.view.ViewCompat
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import org.json.JSONObject

/** Only visible rows have widgets; every bind replaces actions as well as text. */
internal class VaultRowsAdapter(
    private val selecting: Boolean,
    private val selected: (Long) -> Boolean,
    private val click: (JSONObject) -> Unit,
    private val copy: (JSONObject) -> Unit,
) :
    ListAdapter<JSONObject, VaultRowsAdapter.Holder>(
        object : DiffUtil.ItemCallback<JSONObject>() {
            override fun areItemsTheSame(a: JSONObject, b: JSONObject) =
                a.getLong("id") == b.getLong("id")

            override fun areContentsTheSame(a: JSONObject, b: JSONObject) =
                a.getLong("revision") == b.getLong("revision")
        },
    ) {
    init {
        setHasStableIds(true)
    }

    override fun getItemId(position: Int) = getItem(position).getLong("id")

    class Holder(val button: Button) : RecyclerView.ViewHolder(button) {
        var copyAction = View.NO_ID
    }

    override fun onCreateViewHolder(parent: ViewGroup, type: Int): Holder =
        Holder(
            MobileUi.row(parent.context, "Loading item", "") {}
                .apply {
                    layoutParams =
                        RecyclerView.LayoutParams(-1, -2).apply {
                            bottomMargin = MobileUi.dp(context, 10)
                            leftMargin = MobileUi.dp(context, 20)
                            rightMargin = leftMargin
                        }
                },
        )

    override fun onBindViewHolder(holder: Holder, position: Int) {
        val entry = getItem(position)
        val id = entry.getLong("id")
        val rawName = entry.getString("name")
        val name = (if (entry.optBoolean("favorite")) "★ " else "") + rawName
        val kind = entry.getString("kind")
        val user = entry.opt("username") as? String ?: ""
        val host =
            if (user.isNotBlank()) ""
            else
                runCatching {
                    java.net.URI(entry.optJSONArray("urls")?.optString(0).orEmpty()).host
                }
                    .getOrNull()
                    .orEmpty()
        val subtitle =
            listOf(
                    user.ifBlank { host },
                    MobileUi.kindLabel(kind),
                    VaultCommands.tags(entry).joinToString(", "),
                )
                .filter(String::isNotBlank)
                .joinToString(" · ")
        clearActions(holder)
        MobileUi.bindRow(
            holder.button,
            name,
            subtitle,
            if (kind == "login") MobileUi.initial(rawName, kind) else MobileUi.kindBadge(kind),
        ) {
            if (holder.bindingAdapterPosition != RecyclerView.NO_POSITION) {
                click(entry)
                if (selecting) notifyItemChanged(holder.bindingAdapterPosition)
            }
        }
        // bindRow's default margins belong to LinearLayout; the virtual list owns these.
        holder.button.layoutParams =
            RecyclerView.LayoutParams(-1, -2).apply {
                bottomMargin = MobileUi.dp(holder.button.context, 10)
                leftMargin = MobileUi.dp(holder.button.context, 20)
                rightMargin = leftMargin
            }
        val spoken = name + if (subtitle.isBlank()) "" else ", $subtitle"
        holder.button.contentDescription =
            if (selecting) (if (selected(id)) "Selected, " else "Not selected, ") + spoken
            else spoken
        holder.button.isActivated = selecting && selected(id)
        if (holder.button.isActivated)
            holder.button.background = MobileUi.shape(holder.button.context, R.color.pm_accent_soft)
        if (!selecting) {
            holder.button.setOnLongClickListener {
                if (holder.bindingAdapterPosition != RecyclerView.NO_POSITION) copy(entry)
                true
            }
            holder.copyAction =
                ViewCompat.addAccessibilityAction(holder.button, "Copy…") { _, _ ->
                    if (holder.bindingAdapterPosition != RecyclerView.NO_POSITION) copy(entry)
                    true
                }
        }
    }

    private fun clearActions(holder: Holder) {
        if (holder.copyAction != View.NO_ID)
            ViewCompat.removeAccessibilityAction(holder.button, holder.copyAction)
        holder.copyAction = View.NO_ID
        holder.button.setOnLongClickListener(null)
        holder.button.isLongClickable = false
    }

    override fun onViewRecycled(holder: Holder) {
        clearActions(holder)
        holder.button.setOnClickListener(null)
        holder.button.contentDescription = null
        holder.button.text = ""
        super.onViewRecycled(holder)
    }
}

/** Header/footer adapters each own a single view; ConcatAdapter isolates their stable IDs. */
internal class SingleViewAdapter(private val view: View, private val inset: Int = 0) :
    RecyclerView.Adapter<SingleViewAdapter.Holder>() {
    class Holder(val container: android.widget.FrameLayout) : RecyclerView.ViewHolder(container)

    init {
        setHasStableIds(true)
    }

    var shown: Boolean = true
        set(value) {
            if (field != value) {
                field = value
                if (value) notifyItemInserted(0) else notifyItemRemoved(0)
            }
        }

    override fun getItemCount() = if (shown) 1 else 0

    override fun getItemId(position: Int) = 0L

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
        Holder(
            android.widget.FrameLayout(parent.context).apply {
                layoutParams = RecyclerView.LayoutParams(-1, -2)
                setPadding(inset, 0, inset, 0)
            },
        )

    override fun onBindViewHolder(holder: Holder, position: Int) {
        if (view.parent !== holder.container) {
            (view.parent as? ViewGroup)?.removeView(view)
            holder.container.removeAllViews()
            holder.container.addView(view, android.widget.FrameLayout.LayoutParams(-1, -2))
        }
    }
}
