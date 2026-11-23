from conan import ConanFile
from conan.tools.cmake import CMakeToolchain, CMake, cmake_layout, CMakeDeps


class CompressorRecipe(ConanFile):
    #generators = "CMakeToolchain", "CMakeDeps"

    name = "criptolib"
    version = "1.0.1"
    settings = "os", "compiler", "build_type", "arch"
    options = {"shared": [True, False], "fPIC": [True, False]}
    default_options = {"shared": False, "fPIC": True}
    
    # Какие файлы попадут в пакет
    exports_sources = "CMakeLists.txt", "src/*", "include/*"

    def layout(self):
        cmake_layout(self)

    def generate(self):
        # Генерируем файлы для CMake (чтобы потребитель мог найти библиотеку)
        deps = CMakeDeps(self)
        deps.generate()
        tc = CMakeToolchain(self)
        tc.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()

    def package(self):
        # Копируем собранные артефакты в пакет
        cmake = CMake(self)
        cmake.install()

    def package_info(self):
        # Имя библиотеки для линковки
        self.cpp_info.libs = ["criptolib"]

    def requirements(self):
        #self.requires("sdl/3.2.6")
        #self.requires("boost/1.83.0")
        self.requires("openssl/3.3.2")