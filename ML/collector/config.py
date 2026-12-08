import subprocess
import time

from appium import webdriver
from appium.options.android import UiAutomator2Options
from appium.webdriver.common.appiumby import AppiumBy
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, NoSuchElementException
from human_pauses import think, TAP_PAUSE, FORM_PAUSE

#not related note: android virtual mc listen to local host 10.0.2.2
APPIUM_URL = "http://127.0.0.1:4723" # appium server url
PKG = "com.android.insecurebankv2" 
DEVICE = "emulator-5554" # emulator id
LOGIN_ACT = ".LoginActivity"

# configure and start the appium android driver 
def start_driver(retries=4):
    options = UiAutomator2Options()
    options.device_name = DEVICE
    options.platform_name = "Android"
    options.app_package = PKG
    options.app_activity = LOGIN_ACT
    options.auto_grant_permissions = True # grant the app's declared premissions
    options.no_reset = True          # keep app data (server IP, db)
    options.new_command_timeout = 180  # long attacks (MITM, brute force) must not kill the session

    last = None
    for attempt in range(1, retries + 1):
        try:
            driver = webdriver.Remote(
                APPIUM_URL,
                options=options
            )
            dismiss_old_sdk_dialog(driver)
            return driver
        except Exception as exc:
            last = exc
            if attempt == retries:
                break
            # Appium briefly uninstalls/reinstalls io.appium.settings and can
            # drop the proxy socket; both clear up after a short backoff.
            wait = 3 * attempt
            first = str(exc).splitlines()[0][:120] if str(exc) else type(exc).__name__
            print(f"    (start_driver) attempt {attempt}/{retries} failed: {first}; retrying in {wait}s")
            try:
                subprocess.run(["adb", "shell", "am", "force-stop", PKG],
                               capture_output=True, text=True, timeout=20)
            except Exception:
                pass
            time.sleep(wait)
    raise last

# ----- helper functions -----
def find(driver, locator, timeout = 25):
    # elements need sometime to load, so we need to wait
    try:
        return WebDriverWait(driver, timeout).until(EC.presence_of_element_located(locator))
    except NoSuchElementException as exc:
        # Appium prints this as "NoSuchElementError"; the retry loops in
        # user_actions expect TimeoutException, so normalise it.
        raise TimeoutException(str(exc)) from exc

def tap(driver, locator, timeout = 25):
    think(TAP_PAUSE)
    try:
        element = WebDriverWait(driver, timeout).until(EC.element_to_be_clickable(locator))
    except NoSuchElementException as exc:
        raise TimeoutException(str(exc)) from exc
    element.click()
    return

def type_in(driver, locator, text, timeout=25):
    think(FORM_PAUSE)
    element = find(driver, locator, timeout)
    element.clear()
    element.send_keys(str(text))
    # check that the emualtor's keyboard didn't autocompelete anything
    if element.text != str(text):
        driver.execute_script("mobile: replaceElementValue", {"elementId": element.id, "text": str(text)})

    # close the on-screen keyboard so it can't cover the next field or button
    try:
        if driver.is_keyboard_shown():
            driver.hide_keyboard()
    except Exception:
        pass

def by_text(text):
    return (AppiumBy.XPATH, f'//*[@text="{text}"]')

# close the old sdk dialog, when the app start
def dismiss_old_sdk_dialog(driver):
    try:
        locator = (AppiumBy.ID, "android:id/button1")
        tap(driver, locator, timeout=3)
    except TimeoutException:
        pass  
