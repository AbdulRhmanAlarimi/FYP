from config import find, tap, type_in, by_text, PKG
import screens as S
from appium.webdriver.common.appiumby import AppiumBy
from selenium.common.exceptions import TimeoutException
from human_pauses import think, REVIEW_PAUSE, READ_PAUSE


# ------- Helper functions -----------
def dismiss_blocking_dialog(driver):
    """OK any modal that can cover the tile grid (alerts, ANR wait/close)."""
    for rid_ in ("android:id/button1", "android:id/aerr_wait", "android:id/aerr_close"):
        for element in driver.find_elements(AppiumBy.ID, rid_):
            try:
                element.click()
            except Exception:
                pass


def scroll_to_text(driver, text):
    """Scroll a list/grid until `text` is visible (handles off-screen tiles)."""
    try:
        driver.find_element(
            AppiumBy.ANDROID_UIAUTOMATOR,
            'new UiScrollable(new UiSelector().scrollable(true).instance(0))'
            f'.scrollIntoView(new UiSelector().text("{text}").instance(0))',
        )
        return True
    except Exception:
        return False


def open_tile(driver, label):
    last_error = None
    for attempt in range(3):
        try:
            tap(driver, by_text(label), timeout=8)
            think(READ_PAUSE)
            return
        except TimeoutException as exc:
            last_error = exc
            dismiss_blocking_dialog(driver)
            if not on_home(driver):
                try:
                    driver.back()
                    think(0.5)
                except Exception:
                    pass
            if attempt == 0:
                scroll_to_text(driver, label)
            else:
                try:
                    driver.swipe(540, 1600, 540, 600, 300)
                except Exception:
                    pass
            think(0.5)
    raise last_error

def pick_beneficiary(driver, bene_name):
    """Select a beneficiary from the picker list, scrolling until the row is visible.

    The list holds every beneficiary ever registered (it can be very long), so the
    chosen name is usually off-screen and a plain tap times out. The picker is a
    ListView nested in a ScrollView, so try scrolling either container before
    falling back to manual swipes.
    """
    locator = by_text(bene_name)
    try:
        tap(driver, locator, timeout=3)
        return
    except TimeoutException:
        pass
    for scrollable in (
        'new UiSelector().className("android.widget.ListView")',
        'new UiSelector().scrollable(true).instance(0)',
    ):
        try:
            driver.find_element(
                AppiumBy.ANDROID_UIAUTOMATOR,
                f'new UiScrollable({scrollable})'
                f'.scrollIntoView(new UiSelector().text("{bene_name}"))',
            )
            tap(driver, locator, timeout=3)
            return
        except Exception:
            pass
    last_error = None
    for _ in range(15):
        try:
            tap(driver, locator, timeout=2)
            return
        except TimeoutException as exc:
            last_error = exc
            try:
                driver.swipe(540, 1900, 540, 700, 300)
            except Exception:
                pass
            think(0.3)
    raise last_error

def select_from_dropdown(driver, dropwon_id, tile_name):
    tap(driver, dropwon_id)
    tap(driver, by_text(tile_name))

def on_home(driver):
    """True when the post-login tile grid is actually visible."""
    try:
        if driver.find_elements(*S.HOME["logout"]):
            return True
        return bool(driver.find_elements(*by_text(S.TILE["account_details"])))
    except Exception:
        return False


def go_back(driver):
    """Leave the current screen and make sure we are back on the tile grid.

    Some screens (ViewStatement with a JS alert, error dialogs) swallow the
    first BACK press, which used to leave the next action on the wrong screen.
    """
    think(1.5)      # glance at the result/confirmation, then leave
    hide_keyboard(driver)
    for _ in range(4):
        try:
            driver.back()
        except Exception:
            pass
        think(0.4)
        dismiss_blocking_dialog(driver)
        if on_home(driver):
            return

# ------- Login and manage account actions -----------
def login(driver, user, pw):
    type_in(driver, S.LOGIN["username"], user)
    type_in(driver, S.LOGIN["password"], pw)
    tap(driver, S.LOGIN["login_btn"])

def make_typo(rng, text):
    """return a relasitc typo of the given text"""
    i = rng.randrange(len(text))
    typo_class = rng.choice(["drop", "double", "swap", "case"])

    # drop one char first
    if typo_class == "drop" and len(text) > 1:
        typo = text[:i] + text[i + 1:]
    elif typo_class == "double": # double the char at index i
        typo = text[:i] + text[i] + text[i:]
    elif typo_class == "swap" and len(text) > 1: # swap two consectuive chars
        i = min(i, len(text) - 2)
        typo = text[:i] + text[i + 1] + text[i] + text[i + 2: ]
    else: # swap case of the i-th letter
        typo = text[:i] + text[i].swapcase() + text[i + 1:]
    return typo if typo != text else text + text[-1]
    
def login_with_typos(driver, user, pw, rng = None , n_typos = 0):
    """login but with first n_typos first"""
    for _ in range(n_typos):
        login(driver, user, make_typo(rng, pw))
        think(3)  # think time (tries to remeber the password)
        find(driver, S.LOGIN["password"])

    login(driver, user, pw)

def refresh(driver, locator):
    """press the screen's Refresh button and look at the result (optional)"""
    try:
        tap(driver, locator)
        think(READ_PAUSE)
    except TimeoutException:
        dismiss_blocking_dialog(driver)
        think(0.5)

def update_profile(driver, email, refresh_first=False):
    open_tile(driver, S.TILE["profile"])
    if refresh_first:
        refresh(driver, S.PROFILE["refresh"])
    type_in(driver, S.PROFILE["email"], email)
    tap(driver, S.PROFILE["save_btn"])
    go_back(driver)

def change_password_from_tile(driver, new_passw):
    open_tile(driver, S.TILE["change_password"])
    type_in(driver, S.CHANGE_PW["new_pw"], new_passw)
    think(REVIEW_PAUSE)
    tap(driver, S.CHANGE_PW["submit"])

#the app expect us to restart and login after some actions
def restart_and_login(driver, user, pw, rng=None, n_typos=0):
    driver.terminate_app(PKG)
    driver.activate_app(PKG)
    login_with_typos(driver, user, pw, rng, n_typos)

def view_account_detalis(driver):
    open_tile(driver, S.TILE["account_details"])
    find(driver, S.ACCOUNT["list"])
    tap(driver, S.ACCOUNT["refersh_btn"])
    go_back(driver)

def view_statement(driver):
    """use of the View Statement tile (file read + WebView load)"""
    open_tile(driver, S.TILE["statement"])
    think(READ_PAUSE)
    close_popups(driver)
    go_back(driver)

def close_popups(driver):
    """press OK on JavaScript alert boxes: the statement file on the emulator still has <script>alert()
    from the webview_xss attack runs. (RASP events don't show the page content, so the session data is the same)"""
    for _ in range(5):
        ok = driver.find_elements(AppiumBy.ID, "android:id/button1")
        if not ok:
            return
        ok[0].click()
        think(1)

def change_password_and_relogin(driver, user, new_passw):
    """ change password and  restart then log in again"""
    change_password_from_tile(driver, new_passw)
    think(READ_PAUSE)                      
    restart_and_login(driver, user, new_passw)

# ------- Sign up -----------
def signup(driver, user, pw, first, last, email="", phone="", address=""):
    tap(driver, S.LOGIN["create_user"])
    type_in(driver, S.SIGNUP["username"], user)
    type_in(driver, S.SIGNUP["password"], pw)
    type_in(driver, S.SIGNUP["confirm"], pw)
    type_in(driver, S.SIGNUP["first_name"], first)
    type_in(driver, S.SIGNUP["last_name"], last)
    type_in(driver, S.SIGNUP["email"], email)
    type_in(driver, S.SIGNUP["phone"], phone)
    type_in(driver, S.SIGNUP["address"], address)
    tap(driver, S.SIGNUP["create_btn"])
    find(driver, S.LOGIN["password"]) 

# ----- Add & Transfer to beneficiary -------------
def add_beneficiary(driver, name, account, bank, refresh_first=False):
    open_tile(driver, S.TILE["beneficiaries"])
    if refresh_first:
        refresh(driver, S.BENEFICIARY["refresh"])
    type_in(driver, S.BENEFICIARY["name"], name)
    type_in(driver, S.BENEFICIARY["account"], account)
    type_in(driver, S.BENEFICIARY["bank"], bank)
    tap(driver, S.BENEFICIARY["add_btn"])
    go_back(driver)

def delete_beneficiary(driver, name):
    """open the list and press Delete on the row of this beneficiary"""
    open_tile(driver, S.TILE["beneficiaries"])
    tap(driver, (AppiumBy.XPATH, f'//*[@text="{name}"]/../..//*[@resource-id="{PKG}:id/button_deleteBeneficiary"]'))
    think(READ_PAUSE)
    go_back(driver)

def press_get_accounts(driver):
    tap(driver, S.TRANSFER["get_accounts"])
    think(READ_PAUSE)      # wait for the accounts to fill in

def transfer_to_beneficiary(driver, amount, account_from, bene_name, get_accounts=None):
    """get_accounts: press "Get Accounts" "first" (before filling the form), "last" (after picking
    the beneficiary, it then replaces both accounts), "twice" (both), or None (don't press it)"""
    open_tile(driver, S.TILE["transfer"])
    if get_accounts in ("first", "twice"):
        press_get_accounts(driver)
    type_in(driver, S.TRANSFER["from"], account_from)
    tap(driver, S.TRANSFER["pick_bene"])
    pick_beneficiary(driver, bene_name)
    if get_accounts in ("last", "twice"):
        press_get_accounts(driver)
    type_in(driver, S.TRANSFER["amount"], amount)
    think(REVIEW_PAUSE)
    tap(driver, S.TRANSFER["transfer_btn"])
    go_back(driver)

# ------ Deposite & Bill payment ------
def deposit(driver, account, amount, refresh_first=False):
    open_tile(driver, S.TILE["deposit"])
    if refresh_first:
        refresh(driver, S.DEPOSIT["refresh"])
    type_in(driver, S.DEPOSIT["account_override"], account)
    type_in(driver, S.DEPOSIT["amount"], amount)
    think(REVIEW_PAUSE)
    tap(driver, S.DEPOSIT["confirm"])
    go_back(driver)


def pay_bill(driver, bill_category, from_account, bill_num, amount, refresh_after=False):
    open_tile(driver, S.TILE["bill_payment"])
    select_from_dropdown(driver, S.BILL["category"], bill_category)
    select_from_dropdown(driver, S.BILL["from_account"], from_account)
    type_in(driver, S.BILL["number"], bill_num)
    type_in(driver, S.BILL["amount"], amount)
    think(REVIEW_PAUSE)
    tap(driver, S.BILL["pay_btn"])
    if refresh_after:      # check the bill history after paying (refreshing first races with the account list loading)
        refresh(driver, S.BILL["refresh"])
    go_back(driver)


# ---- Sync & Search from the transaction history ------
def sync_and_search_transaction_history(driver, keyword):
    open_tile(driver, S.TILE["transactions"])
    tap(driver, S.TRANSACTION["sync"])
    type_in(driver, S.TRANSACTION["search"], keyword)
    tap(driver, S.TRANSACTION["search_btn"])
    go_back(driver)

#------ set ip & port ------
def set_ip_and_port(driver, ip="10.0.2.2", port="8888"):
    tap(driver, (AppiumBy.ACCESSIBILITY_ID, "More options"))
    tap(driver, by_text("Preferences"))
    type_in(driver, S.PREFS["server_ip"], ip)
    type_in(driver, S.PREFS["server_port"], port)
    tap(driver, S.PREFS["submit"])

def open_preferences(driver):
    """menu > Preferences, look at the server settings, leave without changing them"""
    tap(driver, S.HOME["menu"])
    tap(driver, by_text("Preferences"))
    think(READ_PAUSE)
    go_back(driver)

def logout(driver, via_menu=False):
    """end the session with the Logout button, or with menu > Restart (also logs out)"""
    if via_menu:
        tap(driver, S.HOME["menu"])
        tap(driver, by_text("Restart"))
    else:
        tap(driver, S.HOME["logout"])
    think(2)

# ------ user action with mistakes ------------
def hide_keyboard(driver):
    try:
        if driver.is_keyboard_shown():
            driver.hide_keyboard()
    except Exception:
        pass

ABANDON_TILES = {"DEPOSIT": "deposit", "BILL": "bill_payment",
                 "BENEFICIARY": "beneficiaries", "TRANSFER": "transfer",
                 "PROFILE": "profile"}

def abandon_form(driver, state, field=None, text=""):
    """Open a tile, maybe right some text then close it before submitting anything"""
    open_tile(driver, S.TILE[ABANDON_TILES[state]])
    if field:
        type_in(driver, field, text)
    hide_keyboard(driver)       
    go_back(driver)