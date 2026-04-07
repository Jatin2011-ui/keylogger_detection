### example .py file to utilize cpu 
import time

i = 1

while True:
    print(f"Number: {i}")
    i += 1
    time.sleep(0.05)   # slow down printing (optional)


#import time
#import math

#def cpu_load_simulator():
 #   print("Running controlled continuous CPU load... Press Ctrl+C to stop.")

#    try:
#        while True:
#            # Do some CPU work
#            for i in range(10000):
#                math.sqrt(i * i)#
#
 #           # Small pause to prevent 100% lock
  #          time.sleep(0.01)

#    except KeyboardInterrupt:
 #       print("\nStopped safely.")

#cpu_load_simulator()

