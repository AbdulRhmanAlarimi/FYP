package com.intellirasp.detector;

import android.content.Context;
import android.content.res.AssetManager;
import android.os.Process;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Session-scoped rule engine for the RASP event stream.
 *
 * Rules live in assets/behavior_rules/*.json and are evaluated for every
 * RASP.send() event. A rule matches on the event id, the component and a
 * small set of data conditions. Rules with count_gte fire only after that
 * many matching events in the same session (e.g. repeated failed logins).
 * Once a rule has fired it stays quiet until RaspResponse.newSession().
 */
public class BehaviorRuleEngine {

    private static final String TAG = "IntelliRASP-BEHAVIOR";
    private static final String RULE_DIR = "behavior_rules";

    public static class Hit {
        public final String id;
        public final String name;
        public final String severity;
        public final String action;

        Hit(String id, String name, String severity, String action) {
            this.id = id;
            this.name = name;
            this.severity = severity;
            this.action = action;
        }
    }

    private static class Cond {
        String field;
        String op;
        String value;
        Pattern regex;
    }

    private static class Rule {
        String id;
        String name;
        String severity;
        String action;
        Set<String> eventIds = new HashSet<String>();
        Pattern component;
        List<Cond> conds = new ArrayList<Cond>();
        boolean all = true;
        int countGte = 0;
        int count = 0;
        boolean fired = false;
    }

    private static List<Rule> rules = null;

    /** Call once from RaspApp.onCreate(). Safe to call more than once. */
    public static synchronized void init(Context context) {
        if (rules != null || context == null) return;
        rules = new ArrayList<Rule>();
        try {
            AssetManager am = context.getAssets();
            String[] files = am.list(RULE_DIR);
            if (files == null) return;
            for (String file : files) {
                if (!file.endsWith(".json")) continue;
                InputStream in = am.open(RULE_DIR + "/" + file);
                ByteArrayOutputStream buf = new ByteArrayOutputStream();
                byte[] b = new byte[4096];
                int n;
                while ((n = in.read(b)) != -1) buf.write(b, 0, n);
                in.close();
                try {
                    Rule rule = parse(new JSONObject(buf.toString("UTF-8")));
                    if (rule != null) {
                        rules.add(rule);
                        Log.i(TAG, "Loaded rule " + rule.id + " (" + rule.name + ")");
                    }
                } catch (Exception e) {
                    Log.e(TAG, "Bad behavior rule " + file, e);
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Could not load assets/" + RULE_DIR, e);
        }
    }

    private static Rule parse(JSONObject o) throws Exception {
        Rule r = new Rule();
        r.id = o.getString("id");
        r.name = o.optString("name", r.id);
        r.severity = o.optString("severity", "HIGH");
        r.action = o.optString("action", "alert");

        Object eventId = o.opt("event_id");
        if (eventId instanceof JSONArray) {
            JSONArray arr = (JSONArray) eventId;
            for (int i = 0; i < arr.length(); i++) r.eventIds.add(arr.getString(i));
        } else if (eventId != null) {
            r.eventIds.add(String.valueOf(eventId));
        }
        if (r.eventIds.isEmpty()) return null;

        if (o.has("component_regex")) {
            r.component = Pattern.compile(o.getString("component_regex"),
                    Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
        }
        r.all = !"any".equalsIgnoreCase(o.optString("logic", "all"));
        r.countGte = o.optInt("count_gte", 0);

        JSONArray conditions = o.optJSONArray("conditions");
        if (conditions != null) {
            for (int i = 0; i < conditions.length(); i++) {
                JSONObject c = conditions.getJSONObject(i);
                Cond cond = new Cond();
                cond.field = c.getString("field");
                cond.op = c.getString("op").toLowerCase();
                cond.value = c.optString("value", "");
                if ("@@APP_UID@@".equals(cond.value)) {
                    cond.value = String.valueOf(Process.myUid());
                }
                if ("regex".equals(cond.op) || "nregex".equals(cond.op)) {
                    cond.regex = Pattern.compile(cond.value,
                            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                }
                r.conds.add(cond);
            }
        }
        return r;
    }

    /** Evaluate every rule against one event. Returns the rules that just fired. */
    public static synchronized List<Hit> onEvent(Context context, String eventId,
                                                 String component, JSONObject data) {
        List<Hit> hits = new ArrayList<Hit>();
        if (rules == null) init(context);
        if (rules == null) return hits;

        for (Rule r : rules) {
            if (!r.eventIds.contains(eventId)) continue;
            if (r.component != null) {
                if (component == null || !r.component.matcher(component).find()) continue;
            }
            if (!matches(r, eventId, component, data)) continue;
            r.count++;
            if (r.fired) continue;
            int need = r.countGte > 0 ? r.countGte : 1;
            if (r.count >= need) {
                r.fired = true;
                hits.add(new Hit(r.id, r.name, r.severity, r.action));
            }
        }
        return hits;
    }

    private static boolean matches(Rule r, String eventId, String component, JSONObject data) {
        if (r.conds.isEmpty()) return true;
        for (Cond c : r.conds) {
            boolean ok = eval(c, eventId, component, data);
            if (r.all && !ok) return false;
            if (!r.all && ok) return true;
        }
        return r.all;
    }

    private static boolean eval(Cond c, String eventId, String component, JSONObject data) {
        String actual = field(c.field, eventId, component, data);
        String expected = c.value;
        if ("eq".equals(c.op)) return actual != null && actual.equals(expected);
        if ("ne".equals(c.op)) return actual != null && !actual.equals(expected);
        if ("regex".equals(c.op)) return actual != null && c.regex.matcher(actual).find();
        if ("nregex".equals(c.op)) return actual == null || !c.regex.matcher(actual).find();
        if ("contains".equals(c.op)) return actual != null && actual.contains(expected);
        if ("nonempty".equals(c.op)) return actual != null && actual.length() > 0;
        if ("empty".equals(c.op)) return actual == null || actual.length() == 0;
        if ("in".equals(c.op)) {
            if (actual == null) return false;
            for (String part : expected.split("\\|")) {
                if (part.equals(actual)) return true;
            }
            return false;
        }
        if ("gte".equals(c.op) || "lte".equals(c.op)) {
            try {
                double a = Double.parseDouble(actual);
                double b = Double.parseDouble(expected);
                return "gte".equals(c.op) ? a >= b : a <= b;
            } catch (Exception e) {
                return false;
            }
        }
        return false;
    }

    private static String field(String name, String eventId, String component, JSONObject data) {
        if ("event_id".equals(name)) return eventId;
        if ("component".equals(name)) return component;
        if (data != null && data.has(name) && !data.isNull(name)) {
            Object value = data.opt(name);
            return value == null ? null : String.valueOf(value);
        }
        return null;
    }

    /** Start a new session: clear counters and the once-per-session latches. */
    public static synchronized void reset() {
        if (rules == null) return;
        for (Rule r : rules) {
            r.count = 0;
            r.fired = false;
        }
    }
}
