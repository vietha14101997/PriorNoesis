from py.core import py_base
from vendor.tools.helper import vendor_py_helper


def py_run():
    return py_base(1) + vendor_py_helper(2)
