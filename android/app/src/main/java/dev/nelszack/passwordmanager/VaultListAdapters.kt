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

    class Holder(val button: Button, val style: MobileUi.RowStyle) :
        RecyclerView.ViewHolder(button) {
        var copyAction = View.NO_ID
    }

    override fun onCreateViewHolder(parent: ViewGroup, type: Int): Holder {
        val button = Button(parent.context)
        val style = MobileUi.RowStyle(parent.context)
        style.prepare(button, linearLayout = false)
        button.layoutParams =
            RecyclerView.LayoutParams(-1, -2).apply {
                bottomMargin = MobileUi.dp(parent.context, 10)
                leftMargin = MobileUi.dp(parent.context, 20)
                rightMargin = leftMargin
            }
        return Holder(button, style)
    }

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
            holder.style,
            name,
            subtitle,
            if (kind == "login") MobileUi.initial(rawName, kind) else MobileUi.kindBadge(kind),
            selected = selecting && selected(id),
        ) {
            if (holder.bindingAdapterPosition != RecyclerView.NO_POSITION) {
                click(entry)
                if (selecting) notifyItemChanged(holder.bindingAdapterPosition)
            }
        }
        val spoken = name + if (subtitle.isBlank()) "" else ", $subtitle"
        holder.button.contentDescription =
            if (selecting) (if (selected(id)) "Selected, " else "Not selected, ") + spoken
            else spoken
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
        holder.button.tag = null
        holder.style.clear()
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
