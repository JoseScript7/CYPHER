import cv2
import time
import threading

def trigger_camera_flash():
    """
    Briefly turns on the physical webcam to simulate an attacker 
    successfully connecting to the RTSP honeypot trap.
    Runs in a background thread so it doesn't block the API.
    """
    def _flash():
        try:
            # 0 is usually the default laptop/usb webcam.
            cap = cv2.VideoCapture(0)
            if not cap.isOpened():
                print("[\033[93mCAM TRAP\033[0m] Could not open physical webcam.")
                return
            
            print("[\033[91mCAM TRAP\033[0m] 🚨 PHYSICAL WEBCAM ACTIVATED BY HONEYPOT 🚨")
            
            # Keep the camera strictly open for 3 seconds so the green light stays on
            start_time = time.time()
            while time.time() - start_time < 3.0:
                ret, frame = cap.read()
                if not ret:
                    break
                # We don't need to display the frame, just hold the hardware lock
                time.sleep(0.1) 
                
            cap.release()
            print("[\033[92mCAM TRAP\033[0m] Webcam deactivated. Intruder logged.")
            
        except Exception as e:
            print(f"[\033[93mCAM TRAP\033[0m] Webcam error: {e}")

    # Launch in a daemon thread so it runs silently in the background
    threading.Thread(target=_flash, daemon=True).start()

if __name__ == "__main__":
    # Test the flash when run directly
    print("Testing physical camera trap...")
    trigger_camera_flash()
    time.sleep(4) # Wait for thread to finish
    print("Done.")
