CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -Wpedantic

tracker: main.cpp common.cpp common.hpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -pthread main.cpp common.cpp $(LDFLAGS) -o $@

.PHONY: clean
clean:
	rm -f tracker
