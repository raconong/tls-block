CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17
LDLIBS = -lpcap

TARGET = tls-block
SRC = main.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC) $(LDLIBS)

clean:
	rm -f $(TARGET)
